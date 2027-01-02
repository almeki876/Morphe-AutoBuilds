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
are already collected.  Expected files whose only scan entry
recomputed to ``unknown`` are recovery targets too (PDCA P-30):
an inconclusive entry is not a verdict, and treating it as
recorded made recovery depend on how the unknown happened to
surface.  When every leg's scan was cut off (the
single-leg case) the merge produces no report at all; recovery then
starts from an empty report stamped with this run's provenance
(including scan_started_at), so the manifest hashes alone are
enough to recover.  Every entry in such a report was recovered
in this job, which is what the provenance attests.

Fresh rule (2027-01-01, all legs): no verdict is ever adopted
from a hash lookup of VirusTotal's existing record, however
recent or clean, and no verdict is reused across runs.  For
every expected base file that has neither a conclusive scan
entry nor a recorded failure in the merged report, recovery
first requests a fresh reanalysis (POST /analyse; no base APK
bytes are present in this job and none are needed) and adopts
only the completed analysis it started, proven by analysis_id
and a last_analysis_date at/after provenance.scan_started_at
(minus clock skew).  The one exception is a pending analysis
this same run started in a download leg (first_queued_at
at/after scan_started_at): recovery polls that analysis_id
instead of re-analysing.  A pending analysis_id from a
previous run is never seeded -- it is dropped and a fresh
reanalysis is requested.  A conclusive fresh verdict is
appended to the merged report (never to a portable cache:
verdict reuse is abolished) in the same schema the merge
produces, so the gate and the release notes see it.  Anything
still inconclusive after the bounded budget is left missing
and the gate withholds the pair exactly as before
(fail-closed); this script never fabricates a verdict and
never fails the job.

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
from scripts.resume_forbidden_tags import is_resume_forbidden
from scripts.merge_virustotal_reports import dict_to_scan_result
from src.virustotal_keys import ApiKeyRing, api_keys_from_env, is_quota_error, parse_api_keys
from scripts.virustotal_report import (
    ScanResult,
    EVIDENCE_MAX_ANALYSIS_AGE_SECONDS,
    analysis_date_in_run,
    derive_verdict,
    effective_max_age_seconds,
    markdown_report,
    provenance_scan_started_at,
    record_vt_api_usage,
)

API_BASE = "https://www.virustotal.com/api/v3"
# Retry caps (PDCA P-30): recovery retries transient failures within
# its budget instead of giving up on the first one, but caps keep a
# stuck hash from burning the daily API quota (P-63) or spinning
# past the budget.  The budget deadline remains the hard bound.
MAX_REANALYSIS_ATTEMPTS = 3
MAX_NOT_FOUND_ATTEMPTS = 6
REANALYSIS_BACKOFF_SECONDS = 15.0
# A stale verdict (older than the freshness limit) needs a brand-new
# analysis of a large APK, which routinely outlives the normal 600s
# recovery budget (Prime Video Android TV, 2026-12-25: 97-day-old
# verdict, reanalysis queued, 600s exhausted with no fresh verdict).
# Only that case extends the deadline, to this cap from recovery
# start; the normal budget is unchanged.  Polling backs off so the
# longer wait does not burn API quota (P-63).
STALE_RECOVERY_BUDGET_SECONDS = 1800.0
POLL_INTERVAL_SECONDS = 30.0
MAX_POLL_INTERVAL_SECONDS = 120.0
# How long to wait before re-POSTing /analyse after VT answered 409
# AlreadyExistsError (an analysis is already queued for the hash).
QUEUED_REANALYSIS_RECHECK_SECONDS = 120.0


class VirusTotalApiError(RuntimeError):
    """A VT API error with its code/message preserved.

    The old code collapsed every non-200 into a generic RuntimeError
    naming only the HTTP status, so a 409 AlreadyExistsError (an
    analysis is already queued -- not quota, not auth) was
    indistinguishable in the log from a real failure and burned the
    reanalysis attempt cap.  Callers branch on ``status``/``code``
    and every log/issue line carries the VT code and message.
    """

    def __init__(self, status: int, code: str, message: str, context: str):
        self.status = status
        self.code = code
        self.message = message
        detail = f"{code}: {message}" if code or message else "no error detail"
        super().__init__(f"VirusTotal {context} HTTP {status} ({detail})")

    @property
    def is_already_queued(self) -> bool:
        return self.status == 409 or self.code == "AlreadyExistsError"

    @property
    def is_quota(self) -> bool:
        return is_quota_error(self.status, self.code)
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


def _effective_max_age(attributes: dict[str, Any], max_age: float) -> float:
    """Verdict-dependent freshness for a file record.

    An unsafe record is never reusable, however recent, so
    recovery always re-analyses it instead of accepting the
    possibly-retracted detection as settled.
    """
    stats = _stats(attributes)
    if not stats or sum(stats.values()) == 0:
        return max_age
    verdict = derive_verdict(
        malicious=stats["malicious"],
        suspicious=stats["suspicious"],
        harmless=stats["harmless"],
        undetected=stats["undetected"],
        engines=_engines(attributes),
        failure=stats["failure"],
        timeout=stats["timeout"],
    )
    return effective_max_age_seconds(verdict, max_age, evidence=True)


def _error_code(payload: dict[str, Any]) -> str:
    error = payload.get("error")
    if isinstance(error, dict):
        return str(error.get("code") or "")
    return ""


def _api_error(
    status: int, payload: dict[str, Any], context: str
) -> VirusTotalApiError:
    error = payload.get("error")
    code = ""
    message = ""
    if isinstance(error, dict):
        code = str(error.get("code") or "")
        message = str(error.get("message") or "")[:300]
    return VirusTotalApiError(status, code, message, context)


class VirusTotalLookup:
    """Minimal hash-lookup client (stdlib only).

    Deadline-aware (PDCA P-30): when a deadline is set, the request
    interval wait, the HTTP timeout, and any 429 Retry-After sleep
    are all capped by the remaining budget, and no request starts
    after the deadline.  ``request_count`` feeds the daily API
    consumption ledger (P-63).
    """

    def __init__(
        self,
        api_key: object,
        *,
        request_interval: float,
        opener: Callable[..., Any] = urlopen,
        sleeper: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
        deadline: float | None = None,
    ) -> None:
        self._key_ring = ApiKeyRing(api_key)
        self._interval = max(0.0, request_interval)
        self._opener = opener
        self._sleep = sleeper
        self._clock = clock
        self._deadline = deadline
        self._last_request_at: float | None = None
        self.request_count = 0

    def set_deadline(self, deadline: float) -> None:
        """Bind this client to the recovery budget deadline.

        The deadline must be in the same clock domain as the
        client's clock (both default to time.monotonic).
        """
        self._deadline = deadline

    def _remaining(self) -> float | None:
        if self._deadline is None:
            return None
        return self._deadline - self._clock()

    def _request(self, method: str, url: str) -> tuple[int, dict[str, Any]]:
        while True:
            status, payload, used_key, retry_after = self._request_once(
                method, url
            )
            # P-63: quota exhaustion rotates to the next key and
            # retries immediately; bounded by the key count.  With
            # no spare key the historical behaviour stands (the
            # 429 is returned after the Retry-After wait below).
            if is_quota_error(status, _error_code(payload)):
                next_key = self._key_ring.rotate(used_key)
                if next_key is not None:
                    print(
                        "::warning::VirusTotal quota exhausted on key "
                        f"{self._key_ring.position(used_key)}/"
                        f"{len(self._key_ring)}; switching to key "
                        f"{self._key_ring.position(next_key)}",
                        flush=True,
                    )
                    continue
            if status == 429 and retry_after is not None:
                remaining = self._remaining()
                delay = retry_after
                if remaining is not None:
                    # Never sleep past the recovery budget for a
                    # rate limit; the caller retries within budget
                    # or withholds fail-closed.
                    delay = min(delay, max(0.0, remaining))
                if delay > 0:
                    self._sleep(delay)
            return status, payload

    def _request_once(
        self, method: str, url: str
    ) -> tuple[int, dict[str, Any], str | None, float | None]:
        remaining = self._remaining()
        if remaining is not None and remaining <= 0:
            raise RuntimeError(
                "VirusTotal recovery budget exhausted before request"
            )
        if self._last_request_at is not None and self._interval > 0:
            wait = self._interval - (self._clock() - self._last_request_at)
            if wait > 0:
                if remaining is not None:
                    wait = min(wait, remaining)
                if wait > 0:
                    self._sleep(wait)
        remaining = self._remaining()
        if remaining is not None and remaining <= 0:
            raise RuntimeError(
                "VirusTotal recovery budget exhausted before request"
            )
        timeout = 60.0 if remaining is None else min(60.0, remaining)
        used_key = self._key_ring.current()
        request = Request(url, method=method)
        request.add_header("x-apikey", used_key or "")
        request.add_header("Accept", "application/json")
        self._last_request_at = self._clock()
        self.request_count += 1
        retry_after: float | None = None
        try:
            with self._opener(request, timeout=timeout) as response:
                body = response.read()
                status = int(getattr(response, "status", 200))
        except HTTPError as error:
            body = error.read() if hasattr(error, "read") else b""
            status = int(error.code)
            if status == 429:
                raw_retry_after = (
                    error.headers.get("Retry-After") if error.headers else None
                )
                try:
                    retry_after = (
                        float(raw_retry_after) if raw_retry_after else 60.0
                    )
                except (TypeError, ValueError):
                    retry_after = 60.0
                retry_after = min(max(retry_after, 0.0), 300.0)
        try:
            payload = json.loads(body.decode("utf-8", "replace")) if body else {}
        except (ValueError, UnicodeDecodeError):
            payload = {}
        return (
            status,
            payload if isinstance(payload, dict) else {},
            used_key,
            retry_after,
        )

    def lookup(self, sha256: str) -> dict[str, Any] | None:
        """File attributes for ``sha256``, or None when VT has no record."""
        status, payload = self._request(
            "GET", f"{API_BASE}/files/{quote(sha256)}"
        )
        if status == 404:
            return None
        if status != 200:
            raise _api_error(status, payload, f"lookup for {sha256[:12]}...")
        attributes = payload.get("data", {}).get("attributes", {})
        return attributes if isinstance(attributes, dict) else {}

    def reanalyze(self, sha256: str) -> str | None:
        """Request a fresh analysis; return its ID.

        Returns None when VT answers 409 AlreadyExistsError: an
        analysis for this hash is already queued (typically the
        sibling leg sharing the same base APK requested it first).
        That is progress, not failure -- the caller polls the file
        record for the queued analysis instead of burning attempts.
        """
        status, payload = self._request(
            "POST", f"{API_BASE}/files/{quote(sha256)}/analyse"
        )
        if status not in (200, 201):
            error = _api_error(
                status, payload, f"reanalysis for {sha256[:12]}..."
            )
            if error.is_already_queued:
                print(
                    f"VirusTotal recovery: reanalysis for "
                    f"{sha256[:12]}... is already queued "
                    f"(HTTP {status}, {error.code}: {error.message}); "
                    "polling the file record for its completion.",
                    flush=True,
                )
                return None
            raise error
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
            raise _api_error(status, payload, "analysis lookup")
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
    baseline_date: int | None = None,
) -> dict[str, Any] | None:
    """A merged-report result entry, or None when not conclusive/fresh.

    Fresh rule (2027-01-01): NO verdict -- clean, tolerated or
    unsafe -- is adopted from a plain hash lookup, however
    recent.  Adoption requires proof of an analysis started
    for this recovery/run: a completed ``analysis_id`` poll, or
    (409-queued path only) a file-record date strictly newer
    than ``baseline_date``, the record seen before reanalysis
    was requested -- and even then the caller withholds the
    id-less entry until a follow-up reanalysis supplies an
    analysis_id, because gate fresh proof requires one.  The
    date must also fall inside the evidence window; the gate
    additionally requires it at/after provenance
    scan_started_at (minus clock skew).
    """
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
        "method": "reanalyzed (recovered at release gate)",
        "engines": engines,
        "permalink": f"https://www.virustotal.com/gui/file/{sha256}",
        "last_analysis_date": date,
        "reanalyzed": reanalyzed,
    }
    # PDCA P-30: an unknown verdict is inconclusive, not recovered.
    # Appending it stopped polling and finalized the pair as withheld
    # even though the analysis might still complete within budget;
    # the module contract is that only conclusive verdicts land and
    # anything else stays missing (fail-closed at the gate).
    if entry["verdict"] == "unknown":
        return None
    # Fresh rule: no verdict -- clean, tolerated or unsafe -- is
    # adopted from a plain hash lookup.  Adoption requires proof
    # of an analysis started for this recovery: a completed
    # analysis_id poll, or a file-record date strictly newer than
    # the baseline record seen before reanalysis was requested.
    if not (
        analysis_id
        or (baseline_date is not None and date > baseline_date)
    ):
        return None
    # Same strict validation the merge applies to chunk results; a
    # recovered entry that would not survive the merge never lands.
    if dict_to_scan_result(entry) is None:
        return None
    return entry


def _needs_reanalysis(
    attributes: dict[str, Any], *, now: float, max_age: float
) -> bool:
    """True when a fresh reanalysis must be requested.

    Fresh rule: every existing record needs one, however recent
    or clean -- polling the file record alone can never adopt a
    verdict.  The sole exception is an all-zero stats record (an
    analysis already queued/running): polling is the right wait
    and re-requesting would only burn quota.
    """
    del now, max_age
    stats = _stats(attributes)
    if stats and sum(stats.values()) == 0:
        return False
    return True


def _missing_files(
    payload: dict[str, Any], base_inputs: Path
) -> dict[str, list[str]]:
    """Expected base files needing recovery, grouped by SHA-256.

    A file needs recovery when it has no scan entry, or when every
    entry for it recomputes to ``unknown`` (PDCA P-30: an
    inconclusive entry used to count as recorded, so recovery never
    ran for exactly the pairs it exists for).  A conclusive entry
    (clean, clean-tolerated, or unsafe) settles the file.  A recorded
    scan failure withholds the pair regardless of a recovered entry,
    so those files are skipped -- matched with the gate's strict
    ``"<file>: "`` rule, not substring matching, which let another
    file's failure suppress recovery.
    """
    expected_files = virustotal_gate.expected_base_files(base_inputs)
    expected_hashes = virustotal_gate.expected_base_hashes(base_inputs)
    results = payload.get("results") if isinstance(payload.get("results"), list) else []
    failures = payload.get("failures") if isinstance(payload.get("failures"), list) else []
    scan_started_at = provenance_scan_started_at(payload)
    conclusive = {
        (str(item.get("file") or ""), str(item.get("sha256") or "").casefold())
        for item in results
        if isinstance(item, dict)
        and virustotal_gate.effective_verdict(item, scan_started_at)
        != "unknown"
    }
    missing: dict[str, list[str]] = {}
    for pair, names in expected_files.items():
        pair_hashes = expected_hashes.get(pair) or {}
        for name in names:
            sha256 = pair_hashes.get(name)
            if not sha256 or (name, sha256) in conclusive:
                continue
            if any(
                isinstance(failure, str)
                and virustotal_gate.failure_names_file(failure, name)
                for failure in failures
            ):
                # A recorded scan failure withholds the pair regardless
                # of a recovered entry; do not spend API quota on it.
                continue
            missing.setdefault(sha256, []).append(name)
    return missing


def _provenance_from_env() -> dict[str, object] | None:
    """This run's provenance, or None when any part is unknown."""
    provenance: dict[str, object] = {
        "run_id": os.environ.get("GITHUB_RUN_ID", "").strip(),
        "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT", "").strip(),
        "release_tag": os.environ.get("RELEASE_TAG", "").strip(),
    }
    if not all(provenance.values()):
        return None
    provenance["scan_started_at"] = int(time.time())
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


def _append_recovered(
    payload: dict[str, Any],
    filenames: list[str],
    sha256: str,
    entry: dict[str, Any],
) -> int:
    """Land one recovered conclusive entry in the report payload.

    Unknown entries for the same file+hash are replaced, not kept
    alongside: the gate withholds on any non-clean duplicate, so
    appending next to the inconclusive entry recovery was meant to
    supersede would leave the pair withheld.  Conclusive entries
    are never touched.  Returns the number of file entries written.
    """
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
    for filename in sorted(filenames):
        results[:] = [
            item
            for item in results
            if not (
                isinstance(item, dict)
                and str(item.get("file") or "") == filename
                and str(item.get("sha256") or "").casefold() == sha256
                and virustotal_gate.effective_verdict(
                    item, provenance_scan_started_at(payload)
                )
                == "unknown"
            )
        ]
        results.append(dict(entry, file=filename))
        appended += 1
        print(
            f"VirusTotal recovery: {filename} verdict="
            f"{entry['verdict']} (malicious={entry['malicious']} "
            f"suspicious={entry['suspicious']})",
            flush=True,
        )
    # Fresh rule: recovered verdicts are never written into the
    # portable cache for a later run to reuse.
    return appended


def _record_usage(client: Any, usage_path: Path | None) -> None:
    """Log this run's VT API consumption; update the daily ledger.

    Telemetry only (PDCA P-63): a ledger failure warns and never
    affects verdicts or the job outcome.
    """
    count = getattr(client, "request_count", None)
    if not isinstance(count, int) or isinstance(count, bool):
        return
    print(
        f"VirusTotal API usage (recovery): {count} request(s) this run.",
        flush=True,
    )
    if usage_path is None or count == 0:
        return
    release_tag = os.environ.get("RELEASE_TAG", "").strip()
    if is_resume_forbidden(release_tag):
        # Recovered tag (2027-01-02 synthetic-delta recovery):
        # recording under it would double-count the recovered
        # fold.  Telemetry stays fail-soft (warn + skip); the
        # resume job itself fails at its early guard step.
        print(
            "::warning::VirusTotal API usage ledger not updated: "
            f"release tag {release_tag} is resume-forbidden "
            "(recovered fold; recording would double-count).",
            flush=True,
        )
        return
    try:
        summary = record_vt_api_usage(
            usage_path, count, source="recovery"
        )
    except (OSError, ValueError) as error:
        print(
            f"::warning::VirusTotal API usage ledger not updated: {error}",
            flush=True,
        )
        return
    # Fold-history record for the direct recovery delta: without
    # it, a recovery-only run leaves last_fold_tag stale and the
    # persist guard cannot tell this run's delta from a
    # concurrent run's larger count.  Count is the cumulative
    # (day, source) total after recording, so a same-tag
    # re-recovery updates rather than double-counts landedness.
    fold_tag = os.environ.get("RELEASE_TAG", "").strip()
    if fold_tag:
        try:
            payload = json.loads(
                usage_path.read_text(encoding="utf-8")
            )
            day_entry = payload["days"][summary["day"]]
            cumulative = day_entry["by_source"]["recovery"]
            history = payload.get("fold_history")
            if not isinstance(history, list):
                history = []
            history.append(
                {
                    "tag": fold_tag,
                    "file": "recovery-direct",
                    "day": summary["day"],
                    "source": "recovery",
                    "count": cumulative,
                }
            )
            payload["fold_history"] = history[-500:]
            payload["last_fold_tag"] = fold_tag
            usage_path.write_text(
                json.dumps(payload, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
        except (OSError, ValueError, KeyError, TypeError) as error:
            print(
                "::warning::VirusTotal recovery fold-history "
                f"record not written: {error}",
                flush=True,
            )
    print(
        "VirusTotal API usage (daily ledger): "
        f"{summary['total']} request(s) on {summary['day']} "
        f"(warning threshold {summary['threshold']}).",
        flush=True,
    )
    if summary["over_threshold"]:
        print(
            "::warning::VirusTotal daily API consumption has reached "
            f"{summary['total']} request(s), at or over the warning "
            f"threshold of {summary['threshold']}; quota exhaustion "
            "withholds every pair as unknown (fail-closed).",
            flush=True,
        )


def _inconclusive_reason(
    attributes: dict[str, Any], *, now: float, max_age: float
) -> str:
    """Why a hash lookup did not yield a verdict (for the job log).

    Run 49295497240 polled for the full 600s budget with no log
    line explaining what VirusTotal was returning, so the next
    operator could not tell a queued analysis from a rejected
    entry.  Every inconclusive state now names itself.
    """
    # Submission history distinguishes a stuck reanalysis queue
    # (times_submitted/last_submission_date frozen) from a
    # re-upload that VT accepted (Prime Video, 2026-12-25).
    diagnostic = (
        f"size={attributes.get('size')!r}, "
        f"times_submitted={attributes.get('times_submitted')!r}, "
        f"last_submission_date={attributes.get('last_submission_date')!r}, "
        f"last_analysis_date={attributes.get('last_analysis_date')!r}"
    )
    stats = _stats(attributes)
    if not stats:
        return f"no last_analysis_stats in the file record yet ({diagnostic})"
    if sum(stats.values()) == 0:
        return f"analysis queued or running (stats all zero; {diagnostic})"
    date = attributes.get("last_analysis_date")
    if _fresh_date(attributes, now=now, max_age=_effective_max_age(attributes, max_age)) is None:
        return (
            f"last analysis date {date!r} is missing, stale, or "
            f"invalid ({diagnostic})"
        )
    return (
        "fresh stats present but the verdict is inconclusive "
        f"(unknown) or failed validation (stats={stats})"
    )


def recover(
    report_path: Path,
    markdown_path: Path | None,
    base_inputs: Path,
    *,
    api_key: object,
    budget_seconds: float,
    request_interval: float,
    title: str,
    lookup_factory: Callable[[], VirusTotalLookup] | None = None,
    provenance: dict[str, str] | None = None,
    clock: Callable[[], float] = time.monotonic,
    sleeper: Callable[[float], None] = time.sleep,
    wall_clock: Callable[[], float] = time.time,
    usage_path: Path | None = None,
    stale_budget_seconds: float = STALE_RECOVERY_BUDGET_SECONDS,
) -> int:
    """Append recovered verdicts to the merged report; returns count.

    The budget is a hard deadline (PDCA P-30): no new request starts
    after it, client waits are capped by the remaining time, and
    each recovered verdict is written back immediately so a step
    timeout cannot discard work already done.  Transient failures
    (404 while an upload propagates, a failed reanalysis request, a
    completed-but-inconclusive analysis) are retried within the
    budget under attempt caps instead of ending recovery.
    """
    payload = virustotal_gate.load_report(report_path)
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
        if report_path.is_file():
            # A present-but-unreadable report is corruption, not
            # absence: preserve it as evidence instead of silently
            # overwriting it with the synthesized report (A-L9).
            preserved = report_path.with_name(report_path.name + ".corrupt")
            counter = 1
            while preserved.exists():
                counter += 1
                preserved = report_path.with_name(
                    f"{report_path.name}.corrupt{counter}"
                )
            try:
                report_path.replace(preserved)
                print(
                    "::warning::VirusTotal recovery: merged report "
                    f"{report_path} was unreadable; preserved as "
                    f"{preserved.name} and recovering from manifests.",
                    flush=True,
                )
            except OSError as error:
                print(
                    "::warning::VirusTotal recovery: could not "
                    f"preserve unreadable report {report_path}: {error}",
                    flush=True,
                )
        payload = {
            "results": [],
            "failures": [],
            "cache": {"version": CACHE_VERSION, "results": {}},
        }
        stamp = provenance if provenance is not None else _provenance_from_env()
        if stamp:
            stamp = dict(stamp)
            # Recovery-start proof: analyses this job starts date
            # at/after here, so recovered rows pass the gate's
            # scan-start date proof.  A caller-supplied stamp
            # without it gets recovery start, never a fabricated
            # earlier time.
            if provenance_scan_started_at({"provenance": stamp}) is None:
                stamp["scan_started_at"] = int(wall_clock())
            payload["provenance"] = stamp
        else:
            print(
                "::warning::VirusTotal recovery: run provenance is "
                "incomplete (GITHUB_RUN_ID/GITHUB_RUN_ATTEMPT/"
                "RELEASE_TAG); a recovered report will be withheld "
                "by the gate."
            )
        print(
            "VirusTotal recovery: merged report unavailable; "
            "recovering from base-input manifests."
        )
        # Write the truthful empty report now, not after polling:
        # if the step is killed mid-budget, the gate/notes still see
        # "unknown verdict" for the expected files (fail-closed)
        # instead of a missing report, and recovered entries are
        # appended incrementally from here.
        _write_report(payload, report_path, markdown_path, title)
    if not base_inputs.is_dir():
        print("::warning::VirusTotal recovery skipped: no base-input manifests.")
        return 0
    missing = _missing_files(payload, base_inputs)
    if not missing:
        print("VirusTotal recovery: no missing scan results.")
        return 0
    if not parse_api_keys(api_key):
        print(
            "::warning::VirusTotal recovery skipped: VIRUSTOTAL_API_KEY "
            f"is not configured; {sum(len(v) for v in missing.values())} "
            "base file(s) remain unscanned and will be withheld."
        )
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
    max_age = EVIDENCE_MAX_ANALYSIS_AGE_SECONDS
    started_at = clock()
    deadline = started_at + max(0.0, budget_seconds)
    set_deadline = getattr(client, "set_deadline", None)
    if callable(set_deadline):
        set_deadline(deadline)
    appended_total = 0
    reanalysis_attempts: dict[str, int] = {}
    reanalysis_next_at: dict[str, float] = {}
    not_found_attempts: dict[str, int] = {}
    analysis_ids: dict[str, str] = {}
    # Pending seeding (2027-01-01 judicial order): an analysis_id
    # is seeded ONLY when it proves it was queued in this run
    # (first_queued_at at/after provenance.scan_started_at minus
    # clock skew) -- e.g. a download leg of this run uploaded and
    # was terminated before polling.  A previous run's pending
    # analysis_id is never polled as this run's fresh proof: the
    # record is dropped and the normal path below requests a
    # fresh reanalysis instead.  Seeded only for hashes still
    # missing; entries for settled hashes are dropped too.
    scan_started_at = provenance_scan_started_at(payload)
    pending_analyses = payload.get("pending_analyses")
    if not isinstance(pending_analyses, dict):
        pending_analyses = {}
    for sha256, record in list(pending_analyses.items()):
        if sha256 not in missing or not isinstance(record, dict):
            pending_analyses.pop(sha256, None)
            continue
        seeded = record.get("analysis_id")
        if isinstance(seeded, str) and seeded:
            if analysis_date_in_run(
                record.get("first_queued_at"), scan_started_at
            ):
                analysis_ids[sha256] = seeded
                print(
                    f"VirusTotal recovery: resuming this run's "
                    f"pending analysis for {sha256[:12]}... "
                    f"(first queued "
                    f"{record.get('first_queued_at')!r}).",
                    flush=True,
                )
            else:
                pending_analyses.pop(sha256, None)
                print(
                    "::warning::VirusTotal recovery: dropping "
                    f"pending analysis for {sha256[:12]}... with "
                    "no proof it was queued in this run "
                    f"(first_queued_at="
                    f"{record.get('first_queued_at')!r}, "
                    f"scan_started_at={scan_started_at!r}); "
                    "requesting a fresh reanalysis instead of "
                    "polling a previous run's analysis.",
                    flush=True,
                )
    payload["pending_analyses"] = pending_analyses

    def persist_pending(sha256: str, analysis_id: str | None) -> None:
        record = pending_analyses.get(sha256)
        if not isinstance(record, dict):
            record = {"first_queued_at": int(wall_clock())}
            pending_analyses[sha256] = record
        if analysis_id:
            record["analysis_id"] = analysis_id
            # This analysis started now, in this run: stamp it so
            # a later recovery pass can prove same-run queueing
            # instead of dropping it as a previous run's pending.
            record["first_queued_at"] = int(wall_clock())
        _write_report(payload, report_path, markdown_path, title)
    last_attributes: dict[str, dict[str, Any]] = {}
    # Date of the unsafe record that triggered reanalysis, per
    # hash: only a strictly newer file record proves the fresh
    # analysis completed (the triggering record is never reused).
    baseline_dates: dict[str, int] = {}
    # Hashes whose baseline-newer record already triggered the
    # one follow-up reanalysis that obtains an analysis_id (the
    # 409-queued path has none, and gate fresh proof requires it).
    baseline_followup_done: set[str] = set()
    last_reason: dict[str, str] = {}
    # Per-hash exclusion category for the gate/issue reason, so a
    # withheld pair names 409-queued vs quota vs stale vs no-verdict
    # instead of a silent "unknown" (2026-12-25).
    last_category: dict[str, str] = {}
    # Hashes whose fresh analysis VT confirmed as already queued
    # (409): one request per hash is enough, shared by every file
    # with that hash (missing is already grouped by SHA-256).
    queued_hashes: set[str] = set()
    budget_extended = False
    poll_interval = POLL_INTERVAL_SECONDS
    pending = dict(missing)

    def extend_budget_for_stale(sha256: str, why: str) -> None:
        """Extend the deadline once for a stale-verdict reanalysis.

        Only the stale case (a fresh analysis of a large APK must
        complete from scratch) gets the longer budget; every other
        recovery keeps the normal cap.
        """
        nonlocal deadline, budget_extended
        if budget_extended:
            return
        extended = started_at + max(0.0, stale_budget_seconds)
        if extended <= deadline:
            return
        budget_extended = True
        deadline = extended
        if callable(set_deadline):
            set_deadline(deadline)
        print(
            f"VirusTotal recovery: {sha256[:12]}... {why}; extending "
            f"the recovery budget to {stale_budget_seconds:.0f}s "
            f"(normal budget {budget_seconds:.0f}s).",
            flush=True,
        )

    def accept(sha256: str, entry: dict[str, Any]) -> None:
        # Land and persist immediately: recovery results must
        # survive a later step timeout (P-30).
        nonlocal appended_total
        pending_analyses.pop(sha256, None)
        appended_total += _append_recovered(
            payload, pending.pop(sha256), sha256, entry
        )
        _write_report(payload, report_path, markdown_path, title)

    def maybe_reanalyze(sha256: str) -> bool:
        """Request a fresh analysis, retrying transient failures.

        Returns True when an analysis ID is now being polled.  A
        failed request (429/5xx/transport) no longer ends recovery:
        it is retried with backoff under an attempt cap, because
        polling a stale record alone can never conclude.
        """
        attempts = reanalysis_attempts.get(sha256, 0)
        if attempts >= MAX_REANALYSIS_ATTEMPTS:
            return False
        if clock() < reanalysis_next_at.get(sha256, 0.0):
            return False
        if clock() >= deadline:
            return False
        try:
            analysis_id = client.reanalyze(sha256)
        except (RuntimeError, URLError, OSError) as error:
            # A real failure burns an attempt; the VT code/message
            # rides along in the error text and the category.
            reanalysis_attempts[sha256] = attempts + 1
            if isinstance(error, VirusTotalApiError) and error.is_quota:
                last_category[sha256] = (
                    f"quota: VirusTotal quota exhausted "
                    f"({error.code}: {error.message})"
                )
            else:
                last_category[sha256] = f"reanalysis-error: {error}"
            backoff = min(
                60.0,
                REANALYSIS_BACKOFF_SECONDS * (2 ** attempts),
            )
            reanalysis_next_at[sha256] = clock() + backoff
            print(
                f"::warning::VirusTotal reanalysis request failed "
                f"for {sha256[:12]}... (attempt "
                f"{attempts + 1}/{MAX_REANALYSIS_ATTEMPTS}): {error}; "
                + (
                    "will retry within the budget."
                    if attempts + 1 < MAX_REANALYSIS_ATTEMPTS
                    else "no attempts left, polling the file record."
                ),
                flush=True,
            )
            return False
        if analysis_id is None:
            # 409 AlreadyExistsError: the analysis is already
            # queued.  Do not burn an attempt and do not re-POST
            # every round; poll the file record and recheck only
            # after the queued interval.
            queued_hashes.add(sha256)
            persist_pending(sha256, None)
            last_category[sha256] = (
                "analysis-queued-409: VirusTotal already has a "
                "fresh analysis queued for this hash "
                "(409 AlreadyExistsError); it did not complete "
                "within the recovery budget"
            )
            reanalysis_next_at[sha256] = (
                clock() + QUEUED_REANALYSIS_RECHECK_SECONDS
            )
            extend_budget_for_stale(
                sha256, "has a queued fresh analysis (409)"
            )
            return False
        reanalysis_attempts[sha256] = attempts + 1
        analysis_ids[sha256] = analysis_id
        persist_pending(sha256, analysis_id)
        print(
            f"VirusTotal recovery: requested fresh analysis "
            f"for {sha256[:12]}... (attempt "
            f"{attempts + 1}/{MAX_REANALYSIS_ATTEMPTS})",
            flush=True,
        )
        return True

    def note_reason(sha256: str, reason: str) -> None:
        if last_reason.get(sha256) != reason:
            last_reason[sha256] = reason
            print(
                f"VirusTotal recovery: {sha256[:12]}... not "
                f"conclusive yet: {reason}; still polling.",
                flush=True,
            )

    try:
        while pending and clock() < deadline:
            for sha256 in sorted(pending):
                if clock() >= deadline:
                    break
                analysis_id = analysis_ids.get(sha256)
                if analysis_id:
                    # Poll the analysis we requested, as the
                    # download-leg scanner does.  The file record
                    # can lag a completed analysis; discarding the
                    # ID left recovery unable to tell queued from
                    # completed-but-not-yet-reflected.
                    try:
                        analysis = client.analysis(analysis_id)
                    except (RuntimeError, URLError, OSError) as error:
                        print(
                            f"::warning::VirusTotal recovery analysis "
                            f"lookup failed for {sha256[:12]}...: {error}",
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
                            del analysis_ids[sha256]
                            accept(sha256, entry)
                            continue
                        # Completed but inconclusive: allow a fresh
                        # reanalysis request (backoff + cap) instead
                        # of polling a record that cannot improve.
                        del analysis_ids[sha256]
                        attempts = reanalysis_attempts.get(sha256, 0)
                        reanalysis_next_at[sha256] = clock() + min(
                            60.0,
                            REANALYSIS_BACKOFF_SECONDS
                            * (2 ** max(0, attempts - 1)),
                        )
                        reason = (
                            "requested analysis completed but its "
                            "stats/date were not conclusive; "
                            + (
                                "will request a fresh analysis"
                                if attempts < MAX_REANALYSIS_ATTEMPTS
                                else "no reanalysis attempts left, "
                                "polling the file record"
                            )
                        )
                    elif analysis.get("status") in {"queued", "in-progress"}:
                        reason = f"requested analysis is {analysis['status']}"
                    else:
                        del analysis_ids[sha256]
                        attempts = reanalysis_attempts.get(sha256, 0)
                        reanalysis_next_at[sha256] = clock() + min(
                            60.0,
                            REANALYSIS_BACKOFF_SECONDS
                            * (2 ** max(0, attempts - 1)),
                        )
                        reason = (
                            "requested analysis returned unexpected "
                            f"status {analysis.get('status')!r}; "
                            "polling the file record"
                        )
                    note_reason(sha256, reason)
                    continue
                try:
                    attributes = client.lookup(sha256)
                except (RuntimeError, URLError, OSError) as error:
                    if (
                        isinstance(error, VirusTotalApiError)
                        and error.is_quota
                    ):
                        last_category[sha256] = (
                            "quota: VirusTotal quota exhausted "
                            f"({error.code}: {error.message})"
                        )
                    else:
                        last_category[sha256] = f"lookup-error: {error}"
                    print(
                        f"::warning::VirusTotal recovery lookup failed "
                        f"for {sha256[:12]}...: {error}",
                        flush=True,
                    )
                    # A lookup error is not evidence either way;
                    # keep the hash pending for a later round.
                    continue
                if attributes is None:
                    # VT has no record yet.  The download leg's
                    # upload may still be propagating (eventual
                    # consistency), so retry within the budget
                    # under a cap before giving up (P-30); no base
                    # bytes exist in this job to upload.
                    attempts = not_found_attempts.get(sha256, 0) + 1
                    not_found_attempts[sha256] = attempts
                    if attempts >= MAX_NOT_FOUND_ATTEMPTS:
                        print(
                            f"VirusTotal recovery: no record for "
                            f"{sha256[:12]}... "
                            f"({', '.join(sorted(pending[sha256]))}) "
                            f"after {attempts} lookup(s); the base "
                            "APK upload did not complete in the "
                            "download leg.",
                            flush=True,
                        )
                        del pending[sha256]
                    else:
                        note_reason(
                            sha256,
                            "no VirusTotal record yet "
                            f"(lookup {attempts}/"
                            f"{MAX_NOT_FOUND_ATTEMPTS}); the upload "
                            "may still be propagating",
                        )
                    continue
                last_attributes[sha256] = attributes
                entry = _entry_for(
                    sorted(pending[sha256])[0],
                    sha256,
                    attributes,
                    now=wall_clock(),
                    max_age=max_age,
                    reanalyzed=(
                        reanalysis_attempts.get(sha256, 0) > 0
                        or sha256 in queued_hashes
                    ),
                    baseline_date=baseline_dates.get(sha256),
                )
                if entry is not None and not entry.get("analysis_id"):
                    # Baseline-newer record (409-queued analysis
                    # completed) but no analysis_id: gate fresh
                    # proof requires one, so request one follow-up
                    # reanalysis and poll it by ID.  Bounded to a
                    # single follow-up per hash (quota care); if VT
                    # queues again (409) the pair stays withheld
                    # as unknown rather than shipping id-less.
                    if sha256 not in baseline_followup_done:
                        queued_hashes.discard(sha256)
                        reanalysis_next_at[sha256] = 0.0
                        if maybe_reanalyze(sha256):
                            baseline_followup_done.add(sha256)
                            continue
                        if sha256 in queued_hashes:
                            baseline_followup_done.add(sha256)
                    note_reason(
                        sha256,
                        "fresh record is newer than baseline but "
                        "carries no analysis_id; withholding "
                        "fail-closed",
                    )
                    last_category[sha256] = (
                        "no-fresh-proof: the completed analysis "
                        "carried no analysis_id (409-queued), so "
                        "the verdict cannot prove a same-run "
                        "analysis"
                    )
                    continue
                if entry is not None:
                    accept(sha256, entry)
                    continue
                record_date = attributes.get("last_analysis_date")
                if (
                    sha256 not in baseline_dates
                    and isinstance(record_date, (int, float))
                    and not isinstance(record_date, bool)
                ):
                    baseline_dates[sha256] = int(record_date)
                reason = _inconclusive_reason(
                    attributes, now=wall_clock(), max_age=max_age
                )
                note_reason(sha256, reason)
                stats = _stats(attributes)
                is_stale = (
                    bool(stats)
                    and sum(stats.values()) > 0
                    and _fresh_date(
                        attributes,
                        now=wall_clock(),
                        max_age=_effective_max_age(attributes, max_age),
                    )
                    is None
                )
                if is_stale:
                    if sha256 not in queued_hashes:
                        last_category[sha256] = (
                            "stale-verdict: the recorded VirusTotal "
                            "verdict is unsafe (never reused) or older "
                            f"than the {max_age / 86400:.0f}-day evidence window and the "
                            "fresh analysis did not complete within "
                            "the recovery budget"
                        )
                    extend_budget_for_stale(
                        sha256, "has a stale VirusTotal verdict"
                    )
                elif sha256 not in last_category:
                    last_category[sha256] = f"no-verdict: {reason}"
                # Fresh rule: reanalysis is requested before any
                # record adoption, even when the existing record
                # looks fresh and clean -- the first hash lookup
                # only establishes the baseline date, it is never
                # adopted.  maybe_reanalyze's attempt cap, backoff
                # and 409-queue guards bound the request count.
                maybe_reanalyze(sha256)
            if not pending or clock() >= deadline:
                break
            # Back off between rounds (30s -> 60s -> 120s cap) so
            # the extended stale budget polls less, not more (P-63).
            sleeper(min(poll_interval, max(0.0, deadline - clock())))
            poll_interval = min(
                MAX_POLL_INTERVAL_SECONDS, poll_interval * 2
            )
    finally:
        _record_usage(client, usage_path)

    if pending:
        # Record why each hash stayed inconclusive so the gate's
        # exclusion reason (and the tracking issue) distinguishes
        # 409-queued / quota / stale / no-verdict instead of a
        # silent "unknown".  Notes are keyed by file name; they are
        # not scan failures, so a later recovery run still retries.
        notes = payload.get("recovery_notes")
        if not isinstance(notes, list):
            notes = []
            payload["recovery_notes"] = notes
        for sha256 in sorted(pending):
            category = last_category.get(
                sha256,
                "no-verdict: no conclusive VirusTotal verdict was "
                "recorded within the recovery budget",
            )
            for filename in sorted(pending[sha256]):
                note = f"{filename}: {category}"
                if note not in notes:
                    notes.append(note)
                print(
                    f"::warning::VirusTotal recovery: {note}",
                    flush=True,
                )
        _write_report(payload, report_path, markdown_path, title)
        print(
            "::warning::VirusTotal recovery ended; still missing "
            f"verdicts for {sum(len(v) for v in pending.values())} "
            "base file(s); the gate will withhold those pairs."
        )
    if appended_total:
        print(
            f"VirusTotal recovery: appended {appended_total} "
            f"recovered result(s) to {report_path}."
        )
    return appended_total


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Recover missing VirusTotal verdicts by fresh reanalysis."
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
    raw_stale_budget = os.environ.get(
        "VT_RECOVERY_STALE_BUDGET_SECONDS",
        str(STALE_RECOVERY_BUDGET_SECONDS),
    )
    try:
        stale_budget = float(raw_stale_budget)
    except ValueError:
        print(
            f"::warning::VT_RECOVERY_STALE_BUDGET_SECONDS is not a "
            f"number: {raw_stale_budget!r}; using "
            f"{STALE_RECOVERY_BUDGET_SECONDS:.0f}s."
        )
        stale_budget = STALE_RECOVERY_BUDGET_SECONDS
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
            api_key=api_keys_from_env(),
            budget_seconds=budget,
            stale_budget_seconds=stale_budget,
            request_interval=interval,
            title=args.title,
            usage_path=(
                Path(os.environ["VT_API_USAGE_PATH"])
                if os.environ.get("VT_API_USAGE_PATH", "").strip()
                else None
            ),
        )
    except Exception as error:  # never fail finalization over recovery
        print(f"::warning::VirusTotal recovery failed: {error}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
