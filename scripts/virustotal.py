"""Scan release APKs with VirusTotal before publishing them.

The client is intentionally fail-closed. It uses SHA-256 lookups before uploads,
thread-local HTTP sessions, adaptive request pacing, and a two-phase API that lets
callers start every required analysis before spending quota polling for results.
"""

from __future__ import annotations

import hashlib
import threading
import time
from dataclasses import dataclass, replace
from pathlib import Path
from urllib.parse import quote

from curl_cffi import CurlMime, requests

from src.virustotal_keys import ApiKeyRing, is_quota_error
from scripts.virustotal_report import (  # noqa: F401  (re-exported for existing importers)
    LOW_CONFIDENCE_ENGINES,
    MAJOR_ENGINES,
    ScanResult,
    derive_verdict,
    effective_max_age_seconds,
    markdown_report,
)


API_BASE = "https://www.virustotal.com/api/v3"
SMALL_UPLOAD_LIMIT = 32 * 1024 * 1024
MAX_UPLOAD_SIZE = 650 * 1024 * 1024
RETRYABLE_STATUS_CODES = {408, 424, 429, 500, 502, 503, 504}
# Upper bound for the request interval a 429 response may impose
# (C5-08): an unbounded Retry-After could pin the interval at an
# hour or more, so one rate-limited response would stall the whole
# scan past its job budget.  Requests made sooner than VirusTotal
# asked simply risk another 429, which re-observes the backoff.
MAX_RATE_LIMIT_INTERVAL = 600.0


class VirusTotalError(RuntimeError):
    """Raised when an APK cannot be conclusively scanned."""


class VirusTotalAnalysisTimeout(VirusTotalError):
    """Raised when a queued VirusTotal analysis does not finish in time."""


@dataclass(frozen=True)
class HashLookup:
    sha256: str
    analysis_id: str | None
    stats: dict[str, int]
    engines: dict[str, dict[str, object]]
    method: str
    last_analysis_date: int | None
    reanalyzed: bool


class VirusTotalClient:
    """VirusTotal v3 client with adaptive global request pacing.

    ``request_interval`` is the conservative starting interval. After a window of
    successful requests the limiter probes faster intervals down to
    ``min_request_interval``. HTTP 429 immediately backs off, so high-quota keys
    become faster without making lower-quota keys brittle.
    """

    def __init__(
        self,
        api_key: str | object,
        *,
        request_interval: float,
        poll_interval: float,
        analysis_timeout: float,
        max_retries: int,
        max_analysis_age_days: float = 90,
        min_request_interval: float | None = None,
        rate_success_window: int = 8,
        initial_poll_delay: float = 20,
        global_deadline: float | None = None,
    ) -> None:
        # P-63: api_key may be one key, a comma/newline separated
        # secret value, or an iterable of keys.  On a quota error
        # the ring rotates to the next key (bounded by key count).
        self._key_ring = ApiKeyRing(api_key)
        if not self._key_ring:
            raise VirusTotalError("VirusTotal API key is missing")
        self.request_interval = max(0.0, request_interval)
        if min_request_interval is None:
            min_request_interval = self.request_interval
        self.min_request_interval = max(
            0.0, min(min_request_interval, self.request_interval)
        )
        self.poll_interval = max(0.0, poll_interval)
        self.initial_poll_delay = max(0.0, initial_poll_delay)
        self.analysis_timeout = max(0.0, analysis_timeout)
        self.max_retries = max(0, max_retries)
        self.max_analysis_age_seconds = max(0.0, max_analysis_age_days) * 86400
        self.rate_success_window = max(1, rate_success_window)
        # Monotonic timestamp bounding the whole scan (C5-08): the
        # per-analysis timeout alone allows a worst case far beyond
        # the CI job's timeout, so callers pass the job budget here
        # and every phase (retries, polls) honours what remains.
        self.global_deadline = global_deadline

        self._local = threading.local()
        # Same-hash dedupe (2026-12-25): two legs sharing one base
        # APK hash must not both POST /analyse -- the second gets
        # 409 AlreadyExistsError.  Cache the lookup per hash so one
        # request serves every file with that hash in this process;
        # across jobs the 409 handling below is the dedupe.
        self._lookup_cache: dict[str, HashLookup] = {}
        self._lookup_cache_lock = threading.Lock()
        self._last_request = 0.0
        self._current_request_interval = self.request_interval
        self._successful_requests = 0
        self._rate_limit_lock = threading.Lock()
        # Actual HTTP attempts (incl. key rotations); feeds the
        # daily usage ledger so rotation cannot undercount.
        self.http_request_count = 0

    @property
    def headers(self) -> dict[str, str]:
        return {
            "x-apikey": self._key_ring.current() or "",
            "accept": "application/json",
        }

    @property
    def api_key_count(self) -> int:
        return len(self._key_ring)

    def _session(self) -> requests.Session:
        session = getattr(self._local, "session", None)
        if session is None:
            session = requests.Session()
            self._local.session = session
        return session

    @property
    def current_request_interval(self) -> float:
        with self._rate_limit_lock:
            return self._current_request_interval

    def _rate_limit(self) -> None:
        # Audit D3: reserve the next request slot under the lock, then
        # sleep OUTSIDE it.  The old code slept while holding the lock
        # (up to the 600 s capped interval), serialising every worker
        # behind one sleeper and ignoring the global deadline for the
        # whole sleep.
        with self._rate_limit_lock:
            now = time.monotonic()
            delay = self._current_request_interval - (now - self._last_request)
            if delay > 0:
                self._last_request = now + delay
            else:
                self._last_request = now
                delay = 0.0
        if delay > 0:
            remaining = self._remaining_budget()
            if remaining is not None:
                delay = min(delay, max(remaining, 0.0))
            if delay > 0:
                time.sleep(delay)

    def _observe_success(self) -> None:
        with self._rate_limit_lock:
            self._successful_requests += 1
            if self._successful_requests < self.rate_success_window:
                return
            self._successful_requests = 0
            old_interval = self._current_request_interval
            self._current_request_interval = max(
                self.min_request_interval,
                self._current_request_interval * 0.8,
            )
            if self._current_request_interval < old_interval:
                print(
                    "VirusTotal rate probe succeeded; request interval "
                    f"{old_interval:.2f}s -> {self._current_request_interval:.2f}s",
                    flush=True,
                )

    def _observe_rate_limit(self, retry_after: float) -> None:
        with self._rate_limit_lock:
            self._successful_requests = 0
            old_interval = self._current_request_interval
            self._current_request_interval = min(
                max(
                    self.request_interval,
                    old_interval * 2,
                    retry_after,
                ),
                MAX_RATE_LIMIT_INTERVAL,
            )
            print(
                "::warning::VirusTotal rate limit reached; request interval "
                f"{old_interval:.2f}s -> {self._current_request_interval:.2f}s",
                flush=True,
            )

    @staticmethod
    def _error_message(response: requests.Response) -> str:
        try:
            error = response.json().get("error", {})
            code = error.get("code", f"HTTP {response.status_code}")
            message = error.get("message", response.text[:300])
            return f"{code}: {message}"
        except (ValueError, AttributeError):
            return f"HTTP {response.status_code}: {response.text[:300]}"

    def _remaining_budget(self) -> float | None:
        """Seconds left before the global scan deadline, if one is set."""
        if self.global_deadline is None:
            return None
        return self.global_deadline - time.monotonic()

    def _check_global_deadline(self) -> None:
        remaining = self._remaining_budget()
        if remaining is not None and remaining <= 0:
            raise VirusTotalError(
                "VirusTotal global scan deadline exceeded; the scan "
                "did not finish within its time budget."
            )

    def request(
        self,
        method: str,
        url: str,
        *,
        expected: tuple[int, ...] = (200,),
        file_path: Path | None = None,
    ) -> requests.Response:
        last_error = "unknown error"
        attempt = 0
        while True:
            self._check_global_deadline()
            self._rate_limit()
            response: requests.Response | None = None
            multipart: CurlMime | None = None
            try:
                request_timeout = 180.0
                remaining = self._remaining_budget()
                if remaining is not None:
                    request_timeout = min(request_timeout, max(remaining, 0.1))
                used_key = self._key_ring.current()
                self.http_request_count += 1
                kwargs = {"headers": self.headers, "timeout": request_timeout}
                if file_path is not None:
                    multipart = CurlMime()
                    multipart.addpart(
                        "file",
                        filename=file_path.name,
                        content_type=(
                            "application/vnd.android.package-archive"
                            if file_path.suffix.casefold() == ".apk"
                            else "application/octet-stream"
                        ),
                        local_path=file_path,
                    )
                    kwargs["multipart"] = multipart
                response = self._session().request(method, url, **kwargs)
            except requests.RequestsError as error:
                last_error = self._key_ring.scrub(
                    f"{type(error).__name__}: {error}"
                )
                retryable = True
            else:
                if response.status_code in expected:
                    self._observe_success()
                    return response
                last_error = self._key_ring.scrub(
                    self._error_message(response)
                )
                retryable = response.status_code in RETRYABLE_STATUS_CODES
            finally:
                if multipart is not None:
                    multipart.close()

            # P-63: a quota error exhausts only this key.  Rotate
            # to the next configured key and retry immediately
            # (fresh quota, pacing reset); rotation does not
            # consume a retry attempt and is bounded by the key
            # count because exhausted keys never return.
            if response is not None and is_quota_error(
                response.status_code, last_error
            ):
                next_key = self._key_ring.rotate(used_key)
                if next_key is not None:
                    with self._rate_limit_lock:
                        self._successful_requests = 0
                        self._current_request_interval = (
                            self.request_interval
                        )
                    print(
                        "::warning::VirusTotal quota exhausted on key "
                        f"{self._key_ring.position(used_key)}/"
                        f"{len(self._key_ring)}; switching to key "
                        f"{self._key_ring.position(next_key)}",
                        flush=True,
                    )
                    continue

            retry_after = 0.0
            if response is not None:
                try:
                    retry_after = float(response.headers.get("retry-after", 0))
                except (TypeError, ValueError):
                    retry_after = 0.0
                if response.status_code == 429:
                    self._observe_rate_limit(retry_after)

            if not retryable or attempt >= self.max_retries:
                raise VirusTotalError(f"{method} {url} failed: {last_error}")

            delay = max(retry_after, min(120.0, 15.0 * (2**attempt)))
            remaining = self._remaining_budget()
            if remaining is not None:
                if remaining <= 0:
                    raise VirusTotalError(
                        "VirusTotal global scan deadline exceeded; "
                        f"abandoning retry of {method} {url}."
                    )
                # Never sleep past the deadline: the retry is worth
                # attempting only with whatever budget remains.
                delay = min(delay, remaining)
            print(
                f"::warning::VirusTotal request failed ({last_error}); "
                f"retrying in {delay:.0f}s",
                flush=True,
            )
            time.sleep(delay)
            attempt += 1

    def _start_upload(self, path: Path) -> str:
        if path.stat().st_size > MAX_UPLOAD_SIZE:
            raise VirusTotalError(
                f"{path.name} is larger than VirusTotal's 650 MiB upload limit"
            )
        upload_url = f"{API_BASE}/files"
        if path.stat().st_size > SMALL_UPLOAD_LIMIT:
            response = self.request("GET", f"{API_BASE}/files/upload_url")
            upload_url = str(response.json().get("data") or "")
            if not upload_url.startswith(("https://", "http://")):
                raise VirusTotalError("VirusTotal returned an invalid upload URL")
        print(f"Uploading {path.name} to VirusTotal...", flush=True)
        response = self.request("POST", upload_url, file_path=path)
        analysis_id = str(response.json().get("data", {}).get("id") or "")
        if not analysis_id:
            raise VirusTotalError(
                f"VirusTotal did not return an analysis ID for {path.name}"
            )
        return analysis_id

    # Count keys whose values are verdict evidence (HQ2 #3).
    _STAT_KEYS = (
        "malicious", "suspicious", "harmless", "undetected",
        "timeout", "confirmed-timeout", "failure", "type-unsupported",
    )

    @classmethod
    def _strict_stats(cls, raw_stats: object) -> dict[str, int] | None:
        """Stats dict, or None when any present count is malformed.

        int() coercion truncated malicious=0.9 to a clean 0 and
        counted bools; a present-but-malformed count means the
        evidence itself is corrupt, so the caller must reanalyse /
        fail closed instead of deriving a verdict from it.
        """
        if not isinstance(raw_stats, dict):
            return None
        stats: dict[str, int] = {}
        for key in cls._STAT_KEYS:
            if key not in raw_stats:
                continue
            value = raw_stats[key]
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                return None
            stats[key] = value
        return stats

    @classmethod
    def _stats(cls, attributes: dict) -> dict[str, int]:
        return cls._strict_stats(attributes.get("last_analysis_stats")) or {}

    @staticmethod
    def _verdict_for_stats(
        stats: dict[str, int],
        engines: dict[str, dict[str, object]],
    ) -> str:
        return derive_verdict(
            malicious=stats.get("malicious", 0),
            suspicious=stats.get("suspicious", 0),
            harmless=stats.get("harmless", 0),
            undetected=stats.get("undetected", 0),
            engines=engines,
            failure=stats.get("failure", 0),
            timeout=stats.get("timeout", 0)
            + stats.get("confirmed-timeout", 0),
        )

    @staticmethod
    def _strict_date(raw_date: object) -> int | None:
        if isinstance(raw_date, bool) or not isinstance(raw_date, (int, float)):
            return None
        if float(raw_date) != int(float(raw_date)):
            return None
        return int(raw_date)

    @staticmethod
    def _engine_results(
        attributes: dict,
        key: str,
    ) -> dict[str, dict[str, object]]:
        raw_results = attributes.get(key)
        if not isinstance(raw_results, dict):
            return {}
        results: dict[str, dict[str, object]] = {}
        for engine, raw in raw_results.items():
            if not isinstance(raw, dict):
                # HQ2 #3: a malformed engine entry could be hiding
                # a detection; keep it visible so derive_verdict
                # returns unknown instead of silently dropping it.
                results[str(engine)] = {"category": "__malformed__"}
                continue
            results[str(engine)] = {
                str(field): value
                for field, value in raw.items()
                if isinstance(value, (str, int, float, bool)) or value is None
            }
        return results

    @staticmethod
    def _record_diagnostic(attributes: dict) -> str:
        """Submission-history fields, surfaced in every stale log.

        Prime Video Android TV (2026-12-25): reanalysis stayed
        409-queued for 5+ hours with no fresh verdict, and the log
        could not show whether VT had ever re-submitted the file.
        size/times_submitted/last_submission_date distinguish a
        stuck reanalysis queue from a completed re-upload.
        """
        return (
            f"size={attributes.get('size')!r}, "
            f"times_submitted={attributes.get('times_submitted')!r}, "
            f"last_submission_date="
            f"{attributes.get('last_submission_date')!r}, "
            f"last_analysis_date="
            f"{attributes.get('last_analysis_date')!r}"
        )

    def lookup_hash(self, path: Path, sha256: str) -> HashLookup:
        with self._lookup_cache_lock:
            cached = self._lookup_cache.get(sha256)
        if cached is not None:
            print(
                f"VirusTotal: reusing the in-flight lookup for "
                f"{path.name} (same base APK hash {sha256[:12]}...); "
                "no duplicate reanalysis request.",
                flush=True,
            )
            return cached
        lookup = self._lookup_hash_uncached(path, sha256)
        with self._lookup_cache_lock:
            self._lookup_cache.setdefault(sha256, lookup)
        return lookup

    def _lookup_hash_uncached(self, path: Path, sha256: str) -> HashLookup:
        report_url = f"{API_BASE}/files/{quote(sha256)}"
        response = self.request("GET", report_url, expected=(200, 404))
        if response.status_code == 404:
            return HashLookup(sha256, None, {}, {}, "uploaded", None, False)

        attributes = response.json().get("data", {}).get("attributes", {})
        stats = self._stats(attributes)
        if not stats:
            # No conclusive stats: re-upload the file itself
            # (prepare_lookup).  POST /analyse can sit in VT's
            # reanalysis queue indefinitely (409 AlreadyExistsError
            # for 5+ hours, Prime Video 2026-12-25) and yields no
            # analysis ID to poll; an upload returns one directly.
            print(
                f"VirusTotal record for {path.name} has no conclusive "
                f"stats ({self._record_diagnostic(attributes)}); "
                "re-uploading the file for a fresh analysis.",
                flush=True,
            )
            return HashLookup(sha256, None, {}, {}, "reanalyzed", None, True)

        engines = self._engine_results(attributes, "last_analysis_results")
        last_analysis_date = self._strict_date(
            attributes.get("last_analysis_date")
        )
        # The freshness rule applies to every verdict (C5-01): a clean
        # result older than the limit is just as untrustworthy as a
        # malicious one, because engine signatures change over time.
        # It used to fire only when malware was already detected, so
        # an ancient "clean" was conclusive forever.
        # HQ2 #20: a future-dated analysis never goes stale under an
        # age check and would beat every real re-analysis forever.
        # Unsafe (malicious/suspicious) verdicts are never reused
        # from the record, however recent (2026-12-28, Swift
        # Backup / Huorong): a retracted false positive must be
        # noticed by a fresh query/re-analysis on every scan, not
        # served until an expiry cap passes.  Still-unsafe after
        # re-analysis stays withheld.
        verdict = self._verdict_for_stats(stats, engines)
        max_age_seconds = effective_max_age_seconds(
            verdict, self.max_analysis_age_seconds
        )
        is_stale = (
            verdict == "unsafe"
            or last_analysis_date is None
            or last_analysis_date < 0
            or last_analysis_date > time.time() + 300
            or time.time() - last_analysis_date > max_age_seconds
        )
        if is_stale:
            reason = (
                "is unsafe and unsafe verdicts are never reused"
                if verdict == "unsafe"
                else "has no analysis date or is older than "
                f"{max_age_seconds / 86400:.0f} days"
            )
            print(
                f"Existing VirusTotal result for {path.name} {reason} "
                f"(verdict={verdict}) "
                f"({self._record_diagnostic(attributes)}); "
                "re-uploading the file for a fresh analysis "
                "(POST /analyse queues can stall at 409 with no "
                "analysis ID; an upload returns one).",
                flush=True,
            )
            return HashLookup(
                sha256,
                None,
                stats,
                engines,
                "reanalyzed",
                last_analysis_date,
                True,
            )

        print(
            f"Using existing VirusTotal result for {path.name} "
            f"(SHA-256 {sha256[:12]}...); no upload required.",
            flush=True,
        )
        return HashLookup(
            sha256, None, stats, engines, "hash lookup", last_analysis_date, False
        )

    def prepare_lookup(self, path: Path, lookup: HashLookup) -> HashLookup:
        """Start an upload when needed, but never poll for completion here.

        "reanalyzed" with no analysis ID means the recorded verdict
        was stale/inconclusive: re-upload the file itself instead
        of POST /analyse (see _lookup_hash_uncached).  Same-hash
        legs share one lookup/upload via the lookup cache and the
        caller's hash grouping.
        """
        if lookup.method not in ("uploaded", "reanalyzed"):
            return lookup
        if lookup.analysis_id is not None:
            return lookup
        return replace(lookup, analysis_id=self._start_upload(path))

    def start_analysis(
        self,
        path: Path,
        sha256: str,
    ) -> tuple[
        str | None,
        dict[str, int],
        dict[str, dict[str, object]],
        str,
        int | None,
        bool,
    ]:
        lookup = self.prepare_lookup(path, self.lookup_hash(path, sha256))
        return (
            lookup.analysis_id,
            lookup.stats,
            lookup.engines,
            lookup.method,
            lookup.last_analysis_date,
            lookup.reanalyzed,
        )

    def wait_for_analysis(
        self,
        analysis_id: str,
        filename: str,
    ) -> tuple[dict[str, int], dict[str, dict[str, object]], int | None]:
        deadline = time.monotonic() + self.analysis_timeout
        if self.global_deadline is not None:
            # The job budget wins over the per-analysis timeout
            # (C5-08): polling past it only gets the job killed,
            # losing every verdict collected so far.
            deadline = min(deadline, self.global_deadline)
        encoded_id = quote(analysis_id, safe="")
        first_poll = True
        while time.monotonic() < deadline:
            delay = self.initial_poll_delay if first_poll else self.poll_interval
            first_poll = False
            if delay > 0:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                time.sleep(min(delay, remaining))
            response = self.request(
                "GET", f"{API_BASE}/analyses/{encoded_id}", expected=(200, 404)
            )
            if response.status_code == 404:
                # VirusTotal can answer NotFoundError for a just-started
                # analysis (observed 2026-12-11: claude upload polled
                # ~6 min after upload still 404, blocking the whole
                # release).  Treat it as not-yet-visible and keep
                # polling; the deadline below still fails closed.
                print(
                    f"VirusTotal analysis for {filename}: not found yet; waiting...",
                    flush=True,
                )
                continue
            attributes = response.json().get("data", {}).get("attributes", {})
            status = attributes.get("status")
            if status == "completed":
                stats = self._strict_stats(attributes.get("stats"))
                if stats is None:
                    raise VirusTotalError(
                        f"Completed analysis has malformed statistics for {filename}"
                    )
                engines = self._engine_results(attributes, "results")
                completed_date = self._strict_date(attributes.get("date"))
                if completed_date is not None and (
                    completed_date < 0
                    or completed_date > time.time() + 300
                ):
                    raise VirusTotalError(
                        f"Completed analysis for {filename} is "
                        "future-dated; refusing to trust it"
                    )
                return stats, engines, completed_date
            if status not in {"queued", "in-progress"}:
                raise VirusTotalError(
                    f"Unexpected VirusTotal analysis status for {filename}: {status!r}"
                )
            print(
                f"VirusTotal analysis for {filename}: {status}; waiting...",
                flush=True,
            )
        raise VirusTotalAnalysisTimeout(
            f"VirusTotal analysis timed out after "
            f"{self.analysis_timeout / 60:.0f} minutes for {filename}"
        )

    def wait_for_file_verdict(
        self,
        sha256: str,
        filename: str,
        *,
        after_date: int | None = None,
    ) -> tuple[dict[str, int], dict[str, dict[str, object]], int | None]:
        """Poll the file record for an already-queued analysis (409).

        VT gave no analysis ID because one is already queued for
        this hash; completion shows up as a last_analysis_date
        newer than ``after_date`` (the record that triggered
        reanalysis) with conclusive stats.  The triggering stats
        are never returned as the new verdict -- in particular an
        unsafe record is not its own completion, however recent;
        a same-date flip to clean is a retraction noticed by the
        fresh query and does conclude.  The deadline fails closed.
        """
        deadline = time.monotonic() + self.analysis_timeout
        if self.global_deadline is not None:
            deadline = min(deadline, self.global_deadline)
        report_url = f"{API_BASE}/files/{quote(sha256)}"
        delay = self.initial_poll_delay
        while time.monotonic() < deadline:
            if delay > 0:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                time.sleep(min(delay, remaining))
            delay = min(
                max(self.poll_interval, delay * 2) if delay else self.poll_interval,
                120.0,
            )
            response = self.request(
                "GET", report_url, expected=(200, 404)
            )
            if response.status_code == 404:
                print(
                    f"VirusTotal queued analysis for {filename}: "
                    "file record not visible yet; waiting...",
                    flush=True,
                )
                continue
            attributes = response.json().get("data", {}).get(
                "attributes", {}
            )
            stats = self._stats(attributes)
            date = self._strict_date(
                attributes.get("last_analysis_date")
            )
            engines_now = self._engine_results(
                attributes, "last_analysis_results"
            )
            verdict_now = self._verdict_for_stats(stats, engines_now)
            is_fresh = (
                date is not None
                and 0 <= date <= time.time() + 300
                and time.time() - date <= self.max_analysis_age_seconds
                and (
                    after_date is None
                    or date > after_date
                    or verdict_now != "unsafe"
                )
            )
            completed = sum(
                stats.get(key, 0)
                for key in (
                    "malicious", "suspicious", "harmless", "undetected"
                )
            )
            if is_fresh and completed > 0:
                engines = self._engine_results(
                    attributes, "last_analysis_results"
                )
                return stats, engines, date
            print(
                f"VirusTotal queued analysis for {filename}: "
                f"not fresh/conclusive yet "
                f"({self._record_diagnostic(attributes)}, "
                f"completed_engines={completed}); waiting...",
                flush=True,
            )
        raise VirusTotalAnalysisTimeout(
            "VirusTotal analysis-queued-409: the already-queued "
            f"fresh analysis for {filename} did not complete "
            f"within {self.analysis_timeout / 60:.0f} minutes; "
            "the stale verdict must not be reused"
        )

    def _result_from_lookup(self, path: Path, lookup: HashLookup) -> ScanResult:
        analysis_id = lookup.analysis_id
        stats = lookup.stats
        engines = lookup.engines
        method = lookup.method
        last_analysis_date = lookup.last_analysis_date
        reanalyzed = lookup.reanalyzed
        if not analysis_id and reanalyzed:
            # 409 AlreadyExistsError: a fresh analysis is already
            # queued for this hash; poll the file record.  The
            # stale stats in the lookup are never a verdict.
            try:
                stats, engines, completed_date = (
                    self.wait_for_file_verdict(
                        lookup.sha256,
                        path.name,
                        after_date=lookup.last_analysis_date,
                    )
                )
                last_analysis_date = completed_date or int(time.time())
            except VirusTotalAnalysisTimeout as error:
                raise VirusTotalError(str(error)) from error
        if analysis_id:
            try:
                stats, engines, completed_date = self.wait_for_analysis(
                    analysis_id, path.name
                )
                last_analysis_date = completed_date or int(time.time())
            except VirusTotalAnalysisTimeout as error:
                # Audit D2: the old "stale fallback" returned the
                # previous result whenever a reanalysis timed out —
                # but reanalysis is only ever requested when the
                # previous result was missing or STALE (C5-01), so the
                # fallback deterministically resurrected exactly the
                # stale verdict the freshness rule exists to distrust,
                # and nothing downstream re-checked its date.  A
                # timed-out reanalysis is a scan failure (fail-closed:
                # the pair is withheld), never a verdict.
                raise VirusTotalError(
                    f"VirusTotal reanalysis for {path.name} did not "
                    f"complete; the previous result is stale and must "
                    f"not be reused: {error}"
                ) from error

        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        completed_engines = (
            malicious
            + suspicious
            + stats.get("harmless", 0)
            + stats.get("undetected", 0)
        )
        if completed_engines == 0:
            raise VirusTotalError(
                f"VirusTotal returned no completed engine verdicts for {path.name}"
            )
        detected_engines = {
            engine
            for engine, details in engines.items()
            if details.get("category") in {"malicious", "suspicious"}
        }
        only_low_confidence_malicious = (
            malicious == 1
            and suspicious == 0
            and len(detected_engines) == 1
            and next(iter(detected_engines)) in LOW_CONFIDENCE_ENGINES
        )
        if only_low_confidence_malicious:
            print(
                f"::warning::{path.name}: single low-confidence VirusTotal "
                f"detection ({next(iter(detected_engines))}); allowing release.",
                flush=True,
            )
        verdict = derive_verdict(
            malicious=malicious,
            suspicious=suspicious,
            harmless=stats.get("harmless", 0),
            undetected=stats.get("undetected", 0),
            engines=engines,
            failure=stats.get("failure", 0),
            timeout=stats.get("timeout", 0)
            + stats.get("confirmed-timeout", 0),
        )
        return ScanResult(
            file=path.name,
            sha256=lookup.sha256,
            size=path.stat().st_size,
            analysis_id=analysis_id or "",
            malicious=malicious,
            suspicious=suspicious,
            harmless=stats.get("harmless", 0),
            undetected=stats.get("undetected", 0),
            timeout=stats.get("timeout", 0) + stats.get("confirmed-timeout", 0),
            failure=stats.get("failure", 0),
            unsupported=stats.get("type-unsupported", 0),
            verdict=verdict,
            method=method,
            engines=engines,
            permalink=(
                f"https://www.virustotal.com/gui/file/{lookup.sha256}/detection"
            ),
            last_analysis_date=last_analysis_date,
            reanalyzed=reanalyzed,
        )

    def finish_lookup(self, path: Path, lookup: HashLookup) -> ScanResult:
        """Poll an already prepared lookup and convert it to a final result."""
        return self._result_from_lookup(path, lookup)

    def scan(self, path: Path) -> ScanResult:
        sha256 = sha256_file(path)
        return self.scan_lookup(path, self.lookup_hash(path, sha256))

    def scan_lookup(self, path: Path, lookup: HashLookup) -> ScanResult:
        return self.finish_lookup(path, self.prepare_lookup(path, lookup))


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


