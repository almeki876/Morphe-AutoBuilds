"""Orchestrate fail-closed VirusTotal scanning, fresh every run.

The scanner hashes/deduplicates locally (same-hash files share one
upload), starts a fresh upload analysis for every unique hash --
no persistent-cache hit, no release-cache verdict, and no hash
lookup is ever adopted (2027-01-01 fresh rule, all legs) -- writes
pending analysis IDs out before polling so release-gate recovery
can poll the same analyses, and emits performance telemetry.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, replace
import json
import os
from pathlib import Path
import sys
import threading
import time
from typing import Callable
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from scripts.virustotal import (
    HashLookup,
    ScanResult,
    VirusTotalClient,
    VirusTotalError,
    markdown_report,
    sha256_file,
)
from src.virustotal_keys import api_keys_from_env
from scripts.virustotal_report import (
    cache_max_age_seconds,
    is_passing_verdict,
    parse_cache_entry,
)

def _write_vt_usage_delta(delta_path: Path, requests: int) -> None:
    """Accumulate the per-leg VT usage delta file (PDCA P-63).

    ``record_scan_vt_usage`` is called once per flush with only the
    increment since the previous flush.  Overwriting the delta file
    with that increment (the old behaviour) silently dropped every
    earlier flush from the tail aggregation, undercounting the
    ledger.  Accumulate per (day, source) instead; the entries
    shape also survives a scan crossing UTC midnight.
    """
    try:
        import datetime

        day = datetime.datetime.now(datetime.timezone.utc).strftime(
            "%Y-%m-%d"
        )
        entries: dict[tuple[str, str], int] = {}
        if delta_path.is_file():
            try:
                payload = json.loads(
                    delta_path.read_text(encoding="utf-8")
                )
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
                    count = item["requests"]
                    if (
                        isinstance(count, bool)
                        or not isinstance(count, int)
                        or count < 0
                    ):
                        raise ValueError(f"bad requests value {count!r}")
                    key = (
                        str(item["day"]),
                        str(item.get("source") or "scan"),
                    )
                    entries[key] = entries.get(key, 0) + count
            except (OSError, ValueError, KeyError, TypeError) as error:
                # Fail closed: resetting accumulated consumption
                # with a warning silently undercounts the ledger.
                # Quarantine a marker the aggregate step raises on,
                # then fail loudly here too.
                quarantine = delta_path.with_name(
                    delta_path.stem + ".corrupt.json"
                )
                try:
                    quarantine.write_text(
                        json.dumps(
                            {"corrupt_delta": str(delta_path),
                             "error": str(error)},
                            indent=2,
                        ) + "\n",
                        encoding="utf-8",
                    )
                except OSError:
                    pass
                raise RuntimeError(
                    f"Existing VT usage delta {delta_path} is "
                    f"unreadable ({error}); refusing to reset "
                    "accumulated consumption silently."
                ) from error
        key = (day, "scan")
        entries[key] = entries.get(key, 0) + requests
        delta_path.write_text(
            json.dumps(
                {
                    "version": 2,
                    "entries": [
                        {
                            "day": entry_day,
                            "requests": count,
                            "source": source,
                        }
                        for (entry_day, source), count in sorted(
                            entries.items()
                        )
                    ],
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
    except OSError as error:
        print(f"::warning::Could not write VT usage delta: {error}")


def record_scan_vt_usage(requests: int) -> None:
    """Record scan-side VT API consumption in the daily usage ledger.

    The ledger lives at ``VT_API_USAGE_PATH`` (a committed state
    file the workflow points at the repository root) and is shared
    with the recovery path. ``record_vt_api_usage`` is provided by
    ``scripts.virustotal_report``; when it is not present yet (the
    batches land separately), warn once and continue.  A corrupt
    per-leg delta is fail-closed (2027-01-01): it quarantines a
    marker for the aggregate step and raises, withholding the
    leg instead of silently undercounting the ledger.
    """
    if requests <= 0:
        return
    # Per-leg delta for the tail aggregation (PDCA P-63): every
    # download leg starts from the same committed ledger, so legs
    # cannot each commit it; the delta rides the leg-meta bundle
    # and create-release folds all legs into the ledger once.
    # Written ONLY when VT_USAGE_DELTA_PATH is set (the workflow
    # scan step sets it): defaulting to a CWD-relative file leaked
    # vt-usage-delta.json into the tree on every local/test run.
    delta_env = os.environ.get("VT_USAGE_DELTA_PATH", "").strip()
    if delta_env:
        _write_vt_usage_delta(Path(delta_env), requests)
    path = os.environ.get("VT_API_USAGE_PATH", "").strip()
    if not path:
        return
    try:
        from scripts.virustotal_report import record_vt_api_usage
    except ImportError:
        print(
            "::warning::VT usage ledger recording is unavailable "
            "(record_vt_api_usage not present); scan consumption "
            f"of {requests} request(s) was not recorded."
        )
        return
    try:
        summary = record_vt_api_usage(path, requests, source="scan")
        over_threshold = bool(
            summary.get("over_threshold")
            if isinstance(summary, dict)
            else summary
        )
    except Exception as error:  # accounting must not fail the scan
        print(f"::warning::Could not record VT API usage: {error}")
        return
    if over_threshold:
        print(
            "::warning::VirusTotal daily API usage reached the "
            "warning threshold; see the usage ledger."
        )


CACHE_VERSION = 1
CACHE_ASSET_NAME = "virustotal-cache-v1.json"
CACHE_ENGINE_CATEGORIES = frozenset({"malicious", "suspicious"})


@dataclass
class ScanTelemetry:
    total_files: int = 0
    unique_hashes: int = 0
    duplicate_files: int = 0
    local_cache_entries: int = 0
    release_cache_entries_added: int = 0
    cache_hits: int = 0
    new_hashes: int = 0
    existing_vt_hash_hits: int = 0
    analyses_started: int = 0
    elapsed_seconds: float = 0.0


class InstrumentedVirusTotalClient(VirusTotalClient):
    """VirusTotalClient with thread-safe operational counters."""

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._metrics_lock = threading.Lock()
        self._metrics = {
            "logical_requests": 0,
            "hash_lookups": 0,
            "uploads": 0,
            "reanalysis_requests": 0,
            "analysis_polls": 0,
            "rate_limit_backoffs": 0,
            "rate_accelerations": 0,
        }
        self._interval_samples = 0
        self._interval_sum = 0.0

    def request(self, method: str, url: str, **kwargs):
        interval = self.current_request_interval
        with self._metrics_lock:
            self._metrics["logical_requests"] += 1
            self._interval_samples += 1
            self._interval_sum += interval
            upper_method = method.upper()
            if upper_method == "GET" and "/analyses/" in url:
                self._metrics["analysis_polls"] += 1
            elif upper_method == "POST" and url.rstrip("/").endswith("/analyse"):
                self._metrics["reanalysis_requests"] += 1
            elif upper_method == "GET" and "/files/" in url and not url.endswith("upload_url"):
                self._metrics["hash_lookups"] += 1
            elif upper_method == "POST":
                self._metrics["uploads"] += 1
        return super().request(method, url, **kwargs)

    def _observe_rate_limit(self, retry_after: float) -> None:
        with self._metrics_lock:
            self._metrics["rate_limit_backoffs"] += 1
        super()._observe_rate_limit(retry_after)

    def _observe_success(self) -> None:
        before = self.current_request_interval
        super()._observe_success()
        after = self.current_request_interval
        if after < before:
            with self._metrics_lock:
                self._metrics["rate_accelerations"] += 1

    def telemetry_snapshot(self) -> dict[str, int | float]:
        with self._metrics_lock:
            payload: dict[str, int | float] = dict(self._metrics)
            payload["average_request_interval_seconds"] = (
                self._interval_sum / self._interval_samples
                if self._interval_samples
                else 0.0
            )
        payload["final_request_interval_seconds"] = self.current_request_interval
        return payload


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--directory", type=Path, default=Path("base-apks"))
    parser.add_argument("--markdown", type=Path, default=Path("virustotal_base_results.md"))
    parser.add_argument("--json", type=Path, default=Path("virustotal_base_results.json"))
    parser.add_argument(
        "--cache",
        type=Path,
        default=Path(".cache/virustotal/hash-results.json"),
        help="Legacy hash-cache path; verdicts are never reused "
            "(fresh rule), so it is only checked and ignored.",
    )
    parser.add_argument(
        "--title",
        default="VirusTotal scan results",
        help="Heading used in the Markdown report.",
    )
    parser.add_argument(
        "--fail-on-unsafe",
        action=argparse.BooleanOptionalAction,
        default=True,
        help=(
            "Exit non-zero when a scanned APK is unsafe (default: the "
            "base scan fails the run). With --no-fail-on-unsafe the "
            "scanner still writes the full JSON/Markdown reports but "
            "exits 0, so the per-pair gate in create-release can "
            "withhold the unsafe APKs instead of failing the whole "
            "run. A missing API key still exits 2."
        ),
    )
    parser.add_argument(
        "--fail-on-failure",
        action=argparse.BooleanOptionalAction,
        default=True,
        help=(
            "Exit 2 when any APK could not be conclusively scanned "
            "(default). This is independent of --fail-on-unsafe: "
            "softening unsafe verdicts for the per-pair gate must not "
            "also soften scanner failures (C5-04) — a VirusTotal "
            "outage must fail the job, not turn it green and collapse "
            "the defence-in-depth to the gate alone. Pass "
            "--no-fail-on-failure only when the gate is known to "
            "withhold every failed pair."
        ),
    )
    return parser.parse_args()


def _client(
    api_key: object, *, global_deadline: float | None = None
) -> InstrumentedVirusTotalClient:
    initial_interval = float(os.environ.get("VT_REQUEST_INTERVAL_SECONDS", "8"))
    return InstrumentedVirusTotalClient(
        api_key,
        request_interval=initial_interval,
        min_request_interval=float(os.environ.get("VT_MIN_REQUEST_INTERVAL_SECONDS", "2")),
        rate_success_window=int(os.environ.get("VT_RATE_SUCCESS_WINDOW", "8")),
        poll_interval=float(os.environ.get("VT_POLL_INTERVAL_SECONDS", "30")),
        initial_poll_delay=float(os.environ.get("VT_INITIAL_POLL_DELAY_SECONDS", "20")),
        analysis_timeout=float(os.environ.get("VT_ANALYSIS_TIMEOUT_SECONDS", "2700")),
        max_retries=int(os.environ.get("VT_MAX_RETRIES", "6")),
        global_deadline=global_deadline,
    )


def _atomic_write_json(path: Path, payload: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.part")
    temporary.write_text(
        json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )
    temporary.replace(path)


def _cache_max_age_seconds() -> float:
    """Verdict-reuse limit for any cached analysis: always zero.

    Fresh rule (2027-01-01): no cached verdict -- clean,
    tolerated, unsafe or unknown, however recent -- is ever
    reused; every unique hash is uploaded and analysed in the
    current run.  Delegates to the single shared definition in
    ``scripts.virustotal_report`` (reuse limit zero; the 2-day /
    1-day windows there are evidence limits for same-run rows at
    merge/gate, not reuse windows).
    """
    return cache_max_age_seconds()


def _parse_cache_payload(payload: object) -> dict[str, ScanResult]:
    if not isinstance(payload, dict) or payload.get("version") != CACHE_VERSION:
        return {}
    raw_results = payload.get("results")
    if not isinstance(raw_results, dict):
        return {}

    cache: dict[str, ScanResult] = {}
    dropped = 0
    max_age = _cache_max_age_seconds()
    now = time.time()
    for sha256, raw in raw_results.items():
        if not isinstance(sha256, str):
            continue
        # Fresh rule: parse_cache_entry always returns None -- a
        # cached verdict is by definition not an analysis started
        # in this run, so every stored entry drops here and the
        # hash is uploaded for a fresh analysis instead.
        result = parse_cache_entry(
            sha256, raw, now=now, max_age_seconds=max_age
        )
        if result is None:
            dropped += 1
            continue
        cache[sha256] = result
    if dropped:
        print(
            f"::warning::Dropped {dropped} invalid or expired "
            "VirusTotal cache entry(ies); verdict reuse is abolished, "
            "so each hash is uploaded for a fresh analysis.",
            flush=True,
        )
    return cache


def _load_cache(path: Path) -> dict[str, ScanResult]:
    if not path.is_file():
        return {}
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        print(f"::warning::Ignoring unreadable VirusTotal hash cache {path}: {error}", flush=True)
        return {}
    cache = _parse_cache_payload(payload)
    if not cache and payload:
        print(f"::warning::Ignoring unsupported VirusTotal hash cache format in {path}", flush=True)
    return cache


def _cache_result(result: ScanResult) -> ScanResult:
    detected_engines = {
        engine: details
        for engine, details in result.engines.items()
        if details.get("category") in CACHE_ENGINE_CATEGORIES
    }
    return result if detected_engines == result.engines else replace(result, engines=detected_engines)


def _cache_payload(cache: dict[str, ScanResult]) -> dict[str, object]:
    # Fresh rule: verdicts are never persisted for reuse, so the
    # portable cache payload is always empty.  The shape is kept
    # so report consumers that expect a v1 cache object keep
    # working; parse_cache_entry drops any entry a stale report
    # still carries.
    del cache
    return {"version": CACHE_VERSION, "results": {}}


def _save_cache(path: Path, cache: dict[str, ScanResult]) -> None:
    _atomic_write_json(path, _cache_payload(cache))


def _release_cache_url(repository: str) -> str:
    return f"https://github.com/{repository}/releases/latest/download/{CACHE_ASSET_NAME}"


def _analysis_date(result: ScanResult) -> float:
    date = result.last_analysis_date
    return float(date) if isinstance(date, (int, float)) else float("-inf")


def _restore_release_cache(cache: dict[str, ScanResult]) -> int:
    """Release-cache verdict restore: abolished (fresh rule).

    The latest Release's portable cache asset must never supply a
    verdict for this run, so nothing is fetched or merged,
    whatever VT_RELEASE_CACHE/GITHUB_REPOSITORY say.  Kept as a
    no-op choke point so callers/tests pin the abolition.
    """
    del cache
    return 0


def _dedupe_result_for_path(result: ScanResult, path: Path) -> ScanResult:
    """Same-hash sibling row sharing this run's fresh analysis.

    The label keeps the fresh method prefix and the analysis_id
    ("uploaded (same-hash dedupe)"), so the row still proves an
    analysis started in this run; the old "persistent hash cache"
    label destroyed that proof and is abolished.
    """
    return replace(
        result,
        file=path.name,
        size=path.stat().st_size,
        method=f"{result.method} (same-hash dedupe)",
    )


def _report_result(apk: Path, result: ScanResult) -> None:
    print(
        f"{apk.name}: malicious={result.malicious}, suspicious={result.suspicious}, "
        f"verdict={result.verdict}, method={result.method}",
        flush=True,
    )
    detected = [
        (engine, details)
        for engine, details in result.engines.items()
        if details.get("category") in CACHE_ENGINE_CATEGORIES
    ]
    for engine, details in sorted(detected):
        print(
            f"::warning::{apk.name}: engine={engine}, category={details.get('category')}, "
            f"detection={details.get('result') or 'unspecified'}, "
            f"version={details.get('engine_version') or 'unknown'}, "
            f"update={details.get('engine_update') or 'unknown'}",
            flush=True,
        )
    if not is_passing_verdict(result.verdict) and not detected:
        print(
            f"::warning::{apk.name}: VirusTotal reported detections, but engine-level details were not returned by the API.",
            flush=True,
        )


def _scan_all(
    client: VirusTotalClient,
    apk_files: list[Path],
    cache: dict[str, ScanResult],
    cache_path: Path,
    on_progress: Callable[[list[ScanResult], list[str]], None] | None = None,
    on_pending: Callable[[dict[str, dict[str, object]]], None] | None = None,
    telemetry: ScanTelemetry | None = None,
    deadline: float | None = None,
) -> tuple[list[ScanResult], list[str]]:
    results: list[ScanResult] = []
    failures: list[str] = []
    workers = max(1, min(len(apk_files), int(os.environ.get("VT_WORKERS", "16"))))
    if telemetry:
        telemetry.total_files = len(apk_files)

    print(f"Hashing {len(apk_files)} APK(s) with {workers} worker(s) before deduplication.", flush=True)
    hash_groups: dict[str, list[Path]] = {}
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="vt-hash") as pool:
        pending = {pool.submit(sha256_file, apk): apk for apk in apk_files}
        for future in as_completed(pending):
            apk = pending[future]
            try:
                digest = future.result()
            except OSError as error:
                message = f"{apk.name}: {error}"
                failures.append(message)
                print(f"::error::{message}", file=sys.stderr, flush=True)
                continue
            hash_groups.setdefault(digest, []).append(apk)

    # Deterministic representative per hash: hash completion
    # order (as_completed) must not decide which file is the
    # uploaded representative and which carry the same-hash
    # dedupe label.
    for paths in hash_groups.values():
        paths.sort()
    duplicate_count = len(apk_files) - len(hash_groups)
    if telemetry:
        telemetry.unique_hashes = len(hash_groups)
        telemetry.duplicate_files = duplicate_count
    if duplicate_count:
        print(f"Deduplicated {duplicate_count} duplicate artifact(s) by SHA-256.", flush=True)

    # Fresh rule: every unique hash starts a new upload analysis
    # this run.  The cache argument is retained for call-shape
    # compatibility but never consulted for a verdict (a cache hit
    # adoption is exactly what the fresh rule abolishes).
    del cache, cache_path
    misses = [
        (digest, paths[0]) for digest, paths in sorted(hash_groups.items())
    ]
    if telemetry:
        telemetry.cache_hits = 0
        telemetry.new_hashes = len(misses)
    print(f"Fresh scan: {len(misses)} unique hash(es) to upload; no cache reuse.", flush=True)
    if not misses:
        results.sort(key=lambda result: result.file)
        failures.sort()
        return results, failures

    def progress() -> None:
        if on_progress:
            on_progress(results, failures)

    def fail_hash(digest: str, error: Exception) -> None:
        for path in hash_groups[digest]:
            message = f"{path.name}: {error}"
            failures.append(message)
            print(f"::error::{message}", file=sys.stderr, flush=True)
        progress()

    def accept_result(digest: str, representative: Path, scanned: ScanResult) -> None:
        # Verdicts are never persisted for reuse (fresh rule);
        # same-hash siblings share this run's analysis under a
        # fresh-preserving dedupe label.
        for path in hash_groups[digest]:
            result = scanned if path == representative else _dedupe_result_for_path(scanned, path)
            results.append(result)
            _report_result(path, result)
        progress()

    prepared: list[tuple[str, Path, HashLookup]] = []
    pending_analyses: dict[str, dict[str, object]] = {}

    def note_pending(digest: str, representative: Path, lookup: HashLookup) -> None:
        # Write analysis_id+hash out BEFORE polling (and as each
        # upload starts): if this leg is terminated at the in-job
        # wait cap, the pending chunk lets release-gate recovery
        # poll the very analysis this run started instead of
        # re-analysing or adopting a record.
        if not lookup.analysis_id:
            return
        pending_analyses[digest] = {
            "analysis_id": lookup.analysis_id,
            "first_queued_at": int(time.time()),
            "file": representative.name,
        }
        if on_pending:
            on_pending(dict(pending_analyses))

    def prepare_unique(item: tuple[str, Path]) -> tuple[str, Path, HashLookup]:
        digest, apk = item
        lookup = client.lookup_hash(apk, digest)
        return digest, apk, client.prepare_lookup(apk, lookup)

    def deadline_exceeded() -> bool:
        return deadline is not None and time.monotonic() >= deadline

    outstanding = {digest for digest, _ in misses}

    print("Starting all required VirusTotal uploads before analysis polling.", flush=True)
    pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="vt-start")
    try:
        pending = {pool.submit(prepare_unique, item): item for item in misses}
        for future in as_completed(pending):
            digest, representative = pending[future]
            try:
                digest, representative, lookup = future.result()
                if lookup.analysis_id is None:
                    if telemetry:
                        telemetry.existing_vt_hash_hits += 1
                    accept_result(digest, representative, client.finish_lookup(representative, lookup))
                else:
                    if telemetry:
                        telemetry.analyses_started += 1
                    prepared.append((digest, representative, lookup))
                    note_pending(digest, representative, lookup)
            except (VirusTotalError, OSError, ValueError) as error:
                fail_hash(digest, error)
            outstanding.discard(digest)
            if deadline_exceeded():
                break
    finally:
        # Audit D3: on deadline, do not let the executor's shutdown
        # wait for every in-flight future — that made the deadline
        # stop result processing but not wall-clock time.
        pool.shutdown(wait=not deadline_exceeded(), cancel_futures=True)

    if deadline_exceeded():
        # Global deadline (C5-08): convert everything still
        # unresolved into scan failures instead of letting the job
        # be killed later, which would lose even the completed
        # verdicts.  Already-prepared analyses are not polled.
        error = VirusTotalError(
            "VirusTotal global scan deadline exceeded; the analysis "
            "did not complete within the scan's time budget."
        )
        for digest in sorted(outstanding):
            fail_hash(digest, error)
        outstanding.clear()
        for digest, _representative, _lookup in prepared:
            fail_hash(digest, error)
        prepared = []

    if prepared:
        print(f"Polling {len(prepared)} started VirusTotal analysis/analyses in parallel.", flush=True)

    def finish_unique(item: tuple[str, Path, HashLookup]) -> tuple[str, Path, ScanResult]:
        digest, apk, lookup = item
        return digest, apk, client.finish_lookup(apk, lookup)

    poll_outstanding = {digest for digest, _rep, _lookup in prepared}
    pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="vt-poll")
    try:
        pending = {pool.submit(finish_unique, item): item for item in prepared}
        for future in as_completed(pending):
            digest, representative, _lookup = pending[future]
            try:
                digest, representative, scanned = future.result()
                accept_result(digest, representative, scanned)
            except (VirusTotalError, OSError, ValueError) as error:
                fail_hash(digest, error)
            poll_outstanding.discard(digest)
            if deadline_exceeded():
                break
    finally:
        pool.shutdown(wait=not deadline_exceeded(), cancel_futures=True)

    if deadline_exceeded():
        error = VirusTotalError(
            "VirusTotal global scan deadline exceeded; the analysis "
            "did not complete within the scan's time budget."
        )
        for digest in sorted(poll_outstanding):
            fail_hash(digest, error)
        poll_outstanding.clear()

    results.sort(key=lambda result: result.file)
    failures.sort()
    return results, failures


def _write_reports(
    markdown_path: Path,
    json_path: Path,
    results: list[ScanResult],
    failures: list[str],
    title: str,
    *,
    cache: dict[str, ScanResult] | None = None,
    telemetry: ScanTelemetry | None = None,
    client_metrics: dict[str, int | float] | None = None,
    pending_analyses: dict[str, dict[str, object]] | None = None,
    scan_started_at: int | None = None,
) -> None:
    markdown = markdown_report(results).replace("## VirusTotal scan results", f"## {title}", 1)
    payload: dict[str, object] = {
        "results": [asdict(result) for result in results],
        "failures": failures,
    }
    # Provenance (C5-05): record which run produced this report so
    # the release gate can refuse a stale report left on a draft by
    # a different run (minute-granular tags can collide).
    provenance: dict[str, object] = {}
    for key, env_name in (
        ("run_id", "GITHUB_RUN_ID"),
        ("run_attempt", "GITHUB_RUN_ATTEMPT"),
        ("release_tag", "RELEASE_TAG"),
    ):
        value = os.environ.get(env_name, "").strip()
        if value:
            provenance[key] = value
    if scan_started_at is not None:
        # Fresh-rule provenance: when this run's scan started, so
        # merge/gate can see analyses were started in this run
        # (last_analysis_date at/after this, within evidence age).
        provenance["scan_started_at"] = int(scan_started_at)
    if provenance:
        payload["provenance"] = provenance
    if pending_analyses:
        payload["pending_analyses"] = pending_analyses
    if telemetry is not None:
        payload["telemetry"] = asdict(telemetry)
    if client_metrics is not None:
        payload["api_metrics"] = client_metrics
    if cache is not None:
        payload["cache"] = _cache_payload(cache)
    json_report = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    for path, content in ((markdown_path, markdown), (json_path, json_report)):
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name(f".{path.name}.part")
        temporary.write_text(content, encoding="utf-8")
        temporary.replace(path)


def _write_github_summary(
    telemetry: ScanTelemetry,
    client_metrics: dict[str, int | float],
) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if not summary_path:
        return
    rows = [
        ("APK files", telemetry.total_files),
        ("Unique SHA-256", telemetry.unique_hashes),
        ("Duplicate files avoided", telemetry.duplicate_files),
        ("Local cache entries", telemetry.local_cache_entries),
        ("Release cache entries recovered", telemetry.release_cache_entries_added),
        ("Unique cache hits", telemetry.cache_hits),
        ("New hashes requiring VT", telemetry.new_hashes),
        ("Existing VT hash hits", telemetry.existing_vt_hash_hits),
        ("Analyses started", telemetry.analyses_started),
        ("Logical VT API calls", client_metrics.get("logical_requests", 0)),
        ("Hash lookups", client_metrics.get("hash_lookups", 0)),
        ("Uploads", client_metrics.get("uploads", 0)),
        ("Reanalysis requests", client_metrics.get("reanalysis_requests", 0)),
        ("Analysis polls", client_metrics.get("analysis_polls", 0)),
        ("Rate-limit backoffs", client_metrics.get("rate_limit_backoffs", 0)),
        ("Rate accelerations", client_metrics.get("rate_accelerations", 0)),
        ("Average request interval", f"{float(client_metrics.get('average_request_interval_seconds', 0)):.2f}s"),
        ("Final request interval", f"{float(client_metrics.get('final_request_interval_seconds', 0)):.2f}s"),
        ("VirusTotal stage elapsed", f"{telemetry.elapsed_seconds:.1f}s"),
    ]
    with Path(summary_path).open("a", encoding="utf-8") as stream:
        stream.write("\n## VirusTotal performance\n\n| Metric | Value |\n| --- | ---: |\n")
        for key, value in rows:
            stream.write(f"| {key} | {value} |\n")


def main() -> int:
    args = parse_args()
    api_key = api_keys_from_env()
    if not api_key:
        print("::error::VIRUSTOTAL_API_KEY is missing. Refusing to publish unscanned APKs.", file=sys.stderr)
        return 2

    started = time.monotonic()
    scan_started_at = int(time.time())
    telemetry = ScanTelemetry()
    supported_suffixes = {".apk", ".apkm", ".apks", ".xapk", ".zip"}
    apk_files = sorted(
        path
        for path in args.directory.rglob("*")
        if path.is_file() and path.suffix.casefold() in supported_suffixes
    )

    # Fresh rule: no cache verdict is loaded or restored for
    # reuse; _load_cache/_restore_release_cache are abolition
    # choke points that always yield nothing.
    cache = _load_cache(args.cache)
    telemetry.local_cache_entries = len(cache)
    telemetry.release_cache_entries_added = _restore_release_cache(cache)

    if not apk_files:
        telemetry.elapsed_seconds = time.monotonic() - started
        _write_reports(args.markdown, args.json, [], [], args.title, cache=cache, telemetry=telemetry, scan_started_at=scan_started_at)
        print("::warning::No APK files were produced; skipping VirusTotal scanning because the build failure is reported separately.")
        return 0

    # Global scan budget (C5-08): VT_SCAN_BUDGET_SECONDS bounds the
    # whole scan so its worst case fits the CI job's timeout instead
    # of being killed at the limit and losing every verdict.
    raw_budget = os.environ.get("VT_SCAN_BUDGET_SECONDS", "0")
    try:
        budget = float(raw_budget)
    except ValueError:
        # Audit D8: a set-but-unparsable budget silently disabled the
        # deadline entirely.  Fail loudly instead.
        print(
            f"::error::VT_SCAN_BUDGET_SECONDS is set but not a number: {raw_budget!r}",
            file=sys.stderr,
        )
        return 2
    deadline = started + budget if budget > 0 else None
    if deadline is not None:
        print(
            f"VirusTotal scan budget: {budget:.0f}s (global deadline applies).",
            flush=True,
        )

    client = _client(api_key, global_deadline=deadline)

    # Record consumption incrementally (delta since the last flush)
    # so a scanner terminated at the finalize cap still leaves most
    # of its usage in the ledger instead of none of it.
    recorded_requests = 0
    flush_lock = threading.Lock()

    def flush_vt_usage() -> None:
        nonlocal recorded_requests
        with flush_lock:
            # Count actual HTTP attempts (key rotations included)
            # so the daily ledger cannot undercount consumption.
            total = int(
                getattr(client, "http_request_count", 0)
                or client.telemetry_snapshot().get("logical_requests", 0)
            )
            delta = total - recorded_requests
            if delta > 0:
                recorded_requests = total
                record_scan_vt_usage(delta)

    pending_state: dict[str, dict[str, object]] = {}
    progress_state: dict[str, list] = {"results": [], "failures": []}

    def save_progress(current_results: list[ScanResult], current_failures: list[str]) -> None:
        progress_state["results"] = list(current_results)
        progress_state["failures"] = list(current_failures)
        flush_vt_usage()
        _write_reports(
            args.markdown,
            args.json,
            current_results,
            current_failures,
            args.title,
            cache=cache,
            telemetry=telemetry,
            client_metrics=client.telemetry_snapshot(),
            pending_analyses=dict(pending_state),
            scan_started_at=scan_started_at,
        )

    def save_pending(pending: dict[str, dict[str, object]]) -> None:
        # Pending chunk: analysis_id+hash on disk before polling,
        # so a leg terminated at the wait cap still hands recovery
        # the analyses this run started.
        pending_state.clear()
        pending_state.update(pending)
        save_progress(progress_state["results"], progress_state["failures"])

    results, failures = _scan_all(
        client,
        apk_files,
        cache,
        args.cache,
        on_progress=save_progress,
        on_pending=save_pending,
        telemetry=telemetry,
        deadline=deadline,
    )
    telemetry.elapsed_seconds = time.monotonic() - started
    flush_vt_usage()
    client_metrics = client.telemetry_snapshot()
    _write_reports(
        args.markdown,
        args.json,
        results,
        failures,
        args.title,
        cache=cache,
        telemetry=telemetry,
        client_metrics=client_metrics,
        pending_analyses=dict(pending_state),
        scan_started_at=scan_started_at,
    )
    _write_github_summary(telemetry, client_metrics)

    # RC7-01: a tolerated low-confidence detection is a passing
    # verdict, not an unsafe one — it must not trip --fail-on-unsafe
    # (the release is allowed) nor be silently counted as clean.
    unsafe = [
        result for result in results if not is_passing_verdict(result.verdict)
    ]
    # Audit D1: the two exit conditions are independent and BOTH must
    # be evaluated.  The old flow returned 0 immediately when failures
    # were tolerated via --no-fail-on-failure, never reaching the
    # unsafe check — so --no-fail-on-failure silently disabled
    # --fail-on-unsafe too, the opposite of the documented contract.
    if failures:
        if args.fail_on_failure:
            # Failures are not softened by --no-fail-on-unsafe
            # (C5-04): the reports are written above, and the job
            # fails so a VirusTotal outage cannot masquerade as a
            # completed scan.
            print(f"::error::{len(failures)} APK(s) could not be conclusively scanned. Release blocked.", file=sys.stderr)
            return 2
        # Only with an explicit --no-fail-on-failure: the reports are
        # written; the per-pair gate in create-release withholds the
        # failed pairs instead of failing the run.
        print(
            f"::warning::{len(failures)} APK(s) could not be conclusively "
            "scanned; the release gate will withhold them.",
            flush=True,
        )
    if unsafe:
        if args.fail_on_unsafe:
            print(f"::error::VirusTotal flagged {len(unsafe)} APK(s). Release blocked.", file=sys.stderr)
            return 1
        print(
            f"::warning::VirusTotal flagged {len(unsafe)} APK(s); the "
            "release gate will withhold them.",
            flush=True,
        )
    if failures or unsafe:
        return 0
    print(f"VirusTotal scan passed for all {len(results)} APK(s) in {telemetry.elapsed_seconds:.1f}s.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
