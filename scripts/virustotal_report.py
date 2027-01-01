"""VirusTotal scan result types and their Markdown rendering.

Standard library only, by design. ``scripts/merge_virustotal_reports.py``
runs in the Create Integrated Release job, whose Python setup does not
install third-party dependencies, so the merge step must not pull in
``scripts/virustotal.py`` (which imports ``curl_cffi`` for the scan client).
The client module re-exports these names, so existing importers keep working.
"""

from __future__ import annotations

import datetime
import json
import math
import os
import re
import time
from pathlib import Path
from dataclasses import dataclass, fields
from typing import Any, Iterable, Mapping


# Engine sets behind the verdict rule.  They live here, not in
# ``scripts/virustotal.py``, because the merge step and the release gate
# are standard-library-only and must apply the *same* rule without
# importing the scan client (which pulls in ``curl_cffi``).  The client
# imports these names back, so there is exactly one definition.
LOW_CONFIDENCE_ENGINES = {"MaxSecure", "Gridinsoft"}
# AhnLab-V3 flags every patched/re-signed APK with the same generic
# PUP detection (PUP/Android.Malct.1228668, observed 2026-12-11 on
# five unrelated apps whose base APKs were clean and 60+ engines
# undetected).  A sole AhnLab-V3 detection whose result is a PUP/*
# generic is the same low-confidence shape as RC7-01; any other
# AhnLab-V3 detection still blocks.
TOLERATED_PUP_ENGINES = {"AhnLab-V3"}
# Distinct verdict for the single low-confidence detection the
# pipeline tolerates (RC7-01 / C5-07).  It used to collapse to plain
# "clean", so a report row read "Malicious: 1" next to Result
# "No detections" — a self-contradiction.  The tolerated state is a
# *passing* verdict (the release is allowed), but it must never
# render as "clean" or "No detections" anywhere.
TOLERATED_VERDICT = "clean-tolerated"
PASSING_VERDICTS = frozenset({"clean", TOLERATED_VERDICT})


def is_passing_verdict(value: object) -> bool:
    """True for verdicts that let a file ship: plain clean, or clean
    with one tolerated low-confidence detection."""
    return str(value) in PASSING_VERDICTS


def tolerated_engines(engines: Mapping[str, Any] | None) -> list[str]:
    """Low-confidence engines behind a tolerated detection, sorted.

    Empty for a plain-clean result and for anything that is not a
    single low-confidence detection.
    """
    detected = sorted(
        engine
        for engine, details in (engines or {}).items()
        if isinstance(details, dict)
        and details.get("category") in {"malicious", "suspicious"}
        and (
            engine in LOW_CONFIDENCE_ENGINES
            or (
                engine in TOLERATED_PUP_ENGINES
                and str(details.get("result") or "").startswith("PUP/")
            )
        )
    )
    return detected


# Detailed inspection required before ANY sole tolerated-engine
# generic PUP detection on a base APK may be tolerated (owner
# instruction 2026-12-11: inspect in detail before tolerating;
# audit ledger B-4 covers AhnLab-V3 + MaxSecure + Gridinsoft).
# Patched APKs are not VirusTotal-inspected at all (owner decision
# 2026-12-11: re-signing triggers generic repack detections), so
# this inspection only ever runs on base-APK results.  Tolerance
# is not automatic: every other engine must be non-detecting,
# enough engines must have completed, and the detection must be
# the generic PUP/PUA shape.  Anything else withholds, and the
# evidence is recorded either way.
MIN_INSPECTION_COMPLETED_ENGINES = 30


def _item_counts(item: Mapping[str, Any]) -> dict[str, int]:
    counts = {}
    for key in ("malicious", "suspicious", "harmless", "undetected",
                "timeout", "failure"):
        value = item.get(key)
        counts[key] = value if isinstance(value, int) and not isinstance(value, bool) else 0
    return counts


def _detected_engines(item: Mapping[str, Any]) -> dict[str, dict]:
    engines = item.get("engines")
    if not isinstance(engines, dict):
        return {}
    return {
        engine: details
        for engine, details in engines.items()
        if isinstance(details, dict)
        and details.get("category") in {"malicious", "suspicious"}
    }


# Concrete-malware names that disqualify a detection from the
# generic-PUP tolerance no matter where PUP/PUA appears in it
# (re-audit B-2): ``Trojan.PUP.Dropper``, ``NotPUA.Backdoor`` and
# ``PUA/Trojan...`` all contain a PUP/PUA substring, and the old
# substring rule tolerated every one of them.
_CONCRETE_MALWARE_NAMES = (
    "trojan", "backdoor", "worm", "virus", "ransomware", "spyware",
    "rootkit", "keylogger", "stealer", "dropper", "botnet",
    "cryptominer", "downloader",
)
_DETECTION_TOKEN_RE = re.compile(r"[^a-z0-9]+")


def _is_generic_pup_result(engine: str | None, result: str) -> bool:
    """Generic PUP/PUA detection shape for a tolerated engine.

    Anchored (re-audit B-2): the detection name must START with the
    generic class -- AhnLab-V3's tolerated shape is exactly
    ``PUP/*`` (the verdict rule already requires it), and
    MaxSecure/Gridinsoft must lead with a ``PUP``/``PUA`` token.
    A PUP/PUA substring later in the name (``Trojan.PUP.Dropper``,
    ``NotPUA.Backdoor``) is a concrete detection wearing a generic
    token, not a generic detection; and any concrete-malware name
    anywhere in the string (``PUA/Trojan...``) disqualifies it too.
    """
    lowered = result.lower()
    tokens = [
        token for token in _DETECTION_TOKEN_RE.split(lowered) if token
    ]
    if any(name in lowered for name in _CONCRETE_MALWARE_NAMES):
        return False
    if "rat" in tokens:
        return False
    if engine in TOLERATED_PUP_ENGINES:
        return result.startswith("PUP/")
    return bool(tokens) and tokens[0] in {"pup", "pua"}


def inspect_tolerated_pup(
    final_item: Mapping[str, Any],
    base_items: Iterable[Mapping[str, Any]],
    *,
    require_base_evidence: bool = True,
) -> dict[str, Any]:
    """Inspect a tolerated-PUP candidate; return evidence + verdict.

    ``tolerated`` is True only when every check passes.  The returned
    dict is the recorded evidence (gate report / inspections file):
    detection name and category, other-engine outcome, base verdicts,
    and the list of failed checks when withheld.

    ``require_base_evidence=False`` is the base gate itself: the
    item IS the base APK, so there is no cleaner predecessor to
    compare against; every other check (sole tolerated engine,
    generic shape, counts, completed engines, failure ratio, no
    major corroboration) still applies in full.
    """
    counts = _item_counts(final_item)
    completed = sum(counts[k] for k in
                    ("malicious", "suspicious", "harmless", "undetected"))
    detected = _detected_engines(final_item)
    sole = next(iter(detected)) if len(detected) == 1 else None
    details = detected.get(sole) if sole else {}
    bases = list(base_items)
    base_verdicts = []
    base_detections = []
    for base in bases:
        bc = _item_counts(base)
        base_verdicts.append(derive_verdict(
            malicious=bc["malicious"], suspicious=bc["suspicious"],
            harmless=bc["harmless"], undetected=bc["undetected"],
            engines=base.get("engines") if isinstance(base.get("engines"), dict) else {},
            failure=bc["failure"], timeout=bc["timeout"],
        ))
        base_detections.extend(sorted(_detected_engines(base)))
    failed = []
    if sole not in TOLERATED_PUP_ENGINES and sole not in LOW_CONFIDENCE_ENGINES:
        failed.append(
            "sole detection is not a tolerated engine "
            "(AhnLab-V3/MaxSecure/Gridinsoft)"
        )
    if not _is_generic_pup_result(sole, str(details.get("result") or "")):
        failed.append("detection is not a generic PUP/PUA result")
    if counts["malicious"] != 1 or counts["suspicious"] != 0:
        failed.append("counts are not exactly one malicious, zero suspicious")
    if completed < MIN_INSPECTION_COMPLETED_ENGINES:
        failed.append(
            f"only {completed} engines completed "
            f"(< {MIN_INSPECTION_COMPLETED_ENGINES})")
    if counts["failure"] + counts["timeout"] > completed // 4:
        failed.append("too many engines failed or timed out")
    if any(engine in MAJOR_ENGINES for engine in detected):
        failed.append("a major engine corroborates the detection")
    if not bases and require_base_evidence:
        failed.append("no base-APK scan evidence to compare")
    elif any(v != "clean" for v in base_verdicts):
        failed.append(f"base APK verdict is not clean: {base_verdicts}")
    if base_detections:
        failed.append(
            "base APK has its own detection(s): "
            + ", ".join(sorted(set(base_detections))))
    return {
        "tolerated": not failed,
        "engine": sole or "",
        "detection": str(details.get("result") or ""),
        "category": str(details.get("category") or ""),
        "malicious": counts["malicious"],
        "suspicious": counts["suspicious"],
        "engines_completed": completed,
        "engines_undetected_or_harmless": counts["undetected"] + counts["harmless"],
        "engines_failed_or_timeout": counts["failure"] + counts["timeout"],
        "other_engines_detecting": sorted(e for e in detected if e != sole),
        "base_verdicts": base_verdicts,
        "base_detections": sorted(set(base_detections)),
        "failed_checks": failed,
    }


def verdict_label(result: "ScanResult") -> str:
    """The Result-column label for one scan result (RC7-01).

    Never "No detections" when a detection was tolerated: the row
    already shows Malicious: 1, and the label must agree with it.
    """
    if result.verdict == TOLERATED_VERDICT:
        engines = tolerated_engines(result.engines)
        names = ", ".join(engines) if engines else "low-confidence engine"
        return f"1 low-confidence detection tolerated ({names})"
    if result.verdict == "clean":
        return "No detections"
    return "Blocked"


MAJOR_ENGINES = {
    "Google",
    "Microsoft",
    "Kaspersky",
    "ESET-NOD32",
    "BitDefender",
    "Sophos",
}


# An analysis is only conclusive when at least this many engines
# completed a verdict.  VirusTotal runs ~70 engines per file; an
# analysis where most engines failed and only a couple returned
# "undetected" must not derive "clean" (C5-06).
MIN_COMPLETED_ENGINES = 10


def derive_verdict(
    *,
    malicious: int,
    suspicious: int,
    harmless: int,
    undetected: int,
    engines: Mapping[str, Any] | None,
    failure: int = 0,
    timeout: int = 0,
) -> str:
    """Recompute a verdict from raw counts and engine results.

    This is the single verdict rule for the whole pipeline (the scan
    client uses it for live results; the cache loader, the report merge
    and the release gate use it so a stored ``verdict`` string is never
    trusted on its own).  Returns ``"unknown"`` when too few engines
    completed a verdict, or when more engines failed/timed out than
    completed (audit D5: an analysis with 10 completions and 60
    failures is mostly missing evidence — the completed-count floor
    alone made it "clean"), ``"clean"`` when nothing fired.

    ``type-unsupported`` engines count toward neither side (owner
    decision 2026-12-15, PDCA P-58): an engine that does not support
    this file type offers no evidence for or against the file, so it
    neither dilutes a detection nor blocks publication.  The guards
    against thin evidence are the completed-engine floor
    (``MIN_COMPLETED_ENGINES``) and the failure/timeout majority rule
    above; a malicious or suspicious detection still withholds the
    app regardless of how many engines were type-unsupported.
    Returns ``"clean-tolerated"`` when exactly one low-confidence detection
    fired (RC7-01 — a passing verdict that must never render as
    plain "clean"), and ``"unsafe"`` otherwise.
    """
    # HQ2 #3: counts are evidence, not numbers to coerce.  A float
    # (0.9 truncated to 0 by callers), a bool (True == 1), a negative
    # count cancelling a detection, or a string must never derive a
    # passing verdict: anything but a non-negative int is unknown.
    for count in (malicious, suspicious, harmless, undetected, failure, timeout):
        if isinstance(count, bool) or not isinstance(count, int) or count < 0:
            return "unknown"
    if engines is not None and not isinstance(engines, Mapping):
        return "unknown"
    completed = malicious + suspicious + harmless + undetected
    if completed < MIN_COMPLETED_ENGINES:
        return "unknown"
    if failure + timeout > completed:
        return "unknown"
    # Engine-level evidence must agree with the counts.  A malformed
    # engine entry (non-dict details, missing/unknown category) could
    # be hiding a detection, so it is unknown, never clean.  An empty
    # engines map is legitimate (the portable cache strips
    # undetected engines), so absence alone is not a contradiction.
    known_categories = {
        "harmless", "malicious", "suspicious", "undetected",
        "timeout", "confirmed-timeout", "failure", "type-unsupported",
    }
    detected = set()
    for engine, details in (engines or {}).items():
        if not isinstance(details, dict):
            return "unknown"
        category = details.get("category")
        if category not in known_categories:
            return "unknown"
        if category in {"malicious", "suspicious"}:
            detected.add(engine)
    sole = next(iter(detected)) if len(detected) == 1 else None
    sole_details = (engines or {}).get(sole) if sole else None
    only_low_confidence_malicious = (
        malicious == 1
        and suspicious == 0
        and sole is not None
        and isinstance(sole_details, dict)
        and sole_details.get("category") == "malicious"
        and (
            sole in LOW_CONFIDENCE_ENGINES
            or (
                sole in TOLERATED_PUP_ENGINES
                and isinstance(sole_details, dict)
                and str(sole_details.get("result") or "").startswith("PUP/")
            )
        )
    )
    major_detection = any(
        engine in MAJOR_ENGINES
        and (engines or {}).get(engine, {}).get("category") == "malicious"
        for engine in detected
    )
    if major_detection:
        return "unsafe"
    # RC7-01: a tolerated detection is NOT plain "clean".  It returns
    # the distinct TOLERATED_VERDICT so every consumer — the report
    # label, the release-details verdict columns, the gate — sees the
    # tolerance instead of a bare clean.  Old cached entries that
    # stored "clean" for this shape now fail validation and are
    # re-scanned rather than trusted (fail-safe: the re-derived
    # verdict differs from the stored one).
    if only_low_confidence_malicious:
        return TOLERATED_VERDICT
    # HQ2 #3: engine detections with zero counts are a contradiction
    # the old rule resolved to "clean" (the counts won).  Any
    # non-tolerated detection is unsafe regardless of the counts,
    # and more detected engines than malicious+suspicious counts is
    # likewise unsafe.  (Fewer detected engines than counts is the
    # cache-stripped shape and stays governed by the counts.)
    if detected:
        return "unsafe"
    if suspicious == 0 and malicious == 0:
        return "clean"
    return "unsafe"


@dataclass(frozen=True)
class ScanResult:
    file: str
    sha256: str
    size: int
    analysis_id: str
    malicious: int
    suspicious: int
    harmless: int
    undetected: int
    timeout: int
    failure: int
    unsupported: int
    verdict: str
    method: str
    engines: dict[str, dict[str, object]]
    permalink: str
    last_analysis_date: int | None
    reanalyzed: bool


_SCAN_RESULT_FIELDS = {field.name for field in fields(ScanResult)}


# Fresh-analysis rule (2027-01-01, all legs): a VirusTotal verdict
# may only be USED when it comes from an analysis started in the
# current run -- method "uploaded" or "reanalyzed" (same-hash
# dedupe keeps that prefix) with a non-empty analysis_id.  No
# verdict is ever REUSED across runs: not from the persistent hash
# cache, not from the release cache asset, and not from a hash
# lookup of VT's existing record, however recent or clean.  (The
# unsafe-only zero-reuse rule of 2026-12-28, Swift Backup, is
# subsumed: clean verdicts are re-analysed every run too, so a
# retracted or newly-added detection is always noticed.)
# Reuse limit and evidence limit are separate: reuse is zero for
# every verdict, while a same-run report row remains usable
# EVIDENCE for merge/gate for a short window (2 days; unsafe rows
# 1 day, since unsafe only ever withholds and a stale unsafe row
# must not masquerade as current evidence either).
REUSE_MAX_ANALYSIS_AGE_SECONDS = 0
UNSAFE_MAX_ANALYSIS_AGE_SECONDS = 0
EVIDENCE_MAX_ANALYSIS_AGE_SECONDS = 2 * 86400
UNSAFE_EVIDENCE_MAX_ANALYSIS_AGE_SECONDS = 86400

_FRESH_METHODS = ("uploaded", "reanalyzed")

# Clock-skew allowance for the scan-start proof below: the runner
# clock that stamps provenance.scan_started_at and VirusTotal's
# server clock that stamps last_analysis_date can disagree, and
# scan_started_at is truncated to whole seconds.  300s matches the
# future-date tolerance the gate/merge already apply; it is far
# too small to let a previous run's analysis (hours earlier) pass.
FRESH_ANALYSIS_CLOCK_SKEW_SECONDS = 300


def valid_scan_started_at(value: object) -> float | None:
    """A provenance scan-start epoch, or None when absent/invalid."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    start = float(value)
    if not math.isfinite(start) or start <= 0:
        return None
    return start


def provenance_scan_started_at(payload: object) -> float | None:
    """provenance.scan_started_at of a report payload, or None."""
    if not isinstance(payload, dict):
        return None
    provenance = payload.get("provenance")
    if not isinstance(provenance, dict):
        return None
    return valid_scan_started_at(provenance.get("scan_started_at"))


def analysis_date_in_run(
    date: object, scan_started_at: object
) -> bool:
    """True when an analysis date proves it started in this run.

    Judicial order 2027-01-01: method + analysis_id alone do not
    prove WHEN the analysis started -- a row copied from a
    previous run carries both.  The completion date must be at
    or after the run's scan start (minus the clock-skew
    allowance), and a missing/invalid scan_started_at in
    provenance proves nothing, so the row withholds.
    """
    start = valid_scan_started_at(scan_started_at)
    if start is None:
        return False
    if isinstance(date, bool) or not isinstance(date, (int, float)):
        return False
    value = float(date)
    if not math.isfinite(value):
        return False
    return value >= start - FRESH_ANALYSIS_CLOCK_SKEW_SECONDS


def is_fresh_analysis_in_run(
    item: object, scan_started_at: object
) -> bool:
    """Fresh proof including the scan-start date proof.

    is_fresh_analysis (method + analysis_id) AND
    last_analysis_date >= scan_started_at - skew.  Merge and
    gate both require this; a row whose provenance carries no
    scan_started_at is never fresh.
    """
    if not is_fresh_analysis(item):
        return False
    if isinstance(item, ScanResult):
        date = item.last_analysis_date
    elif isinstance(item, dict):
        date = item.get("last_analysis_date")
    else:
        return False
    return analysis_date_in_run(date, scan_started_at)


def is_fresh_analysis(item: object) -> bool:
    """True when a result row proves a same-run-started analysis.

    Accepts a ScanResult or a report dict.  Fresh means the method
    is "uploaded"/"reanalyzed" (optionally suffixed, e.g.
    "uploaded (same-hash dedupe)" or "reanalyzed (recovered at
    release gate)") AND analysis_id is a non-empty string.  Hash
    lookup, persistent/release cache, and id-less rows are never
    fresh, whatever their date or verdict.
    """
    if isinstance(item, ScanResult):
        method, analysis_id = item.method, item.analysis_id
    elif isinstance(item, dict):
        method, analysis_id = item.get("method"), item.get("analysis_id")
    else:
        return False
    if not isinstance(method, str) or not isinstance(analysis_id, str):
        return False
    if not analysis_id.strip():
        return False
    base = method.strip().casefold()
    return any(
        base == fresh or base.startswith(fresh + " ")
        or base.startswith(fresh + "(")
        for fresh in _FRESH_METHODS
    )


def effective_max_age_seconds(
    verdict: object,
    max_age_seconds: float | None = None,
    *,
    evidence: bool = False,
) -> float:
    """Age limit for one verdict: reuse (default) or evidence.

    Reuse is always zero (see above), whatever limit a caller
    configured historically.  With ``evidence=True`` (merge/gate
    judging this run's report rows) the limit is the evidence
    window: 1 day for unsafe, 2 days otherwise, never above a
    smaller caller-supplied cap.
    """
    if not evidence:
        return REUSE_MAX_ANALYSIS_AGE_SECONDS
    cap = (
        UNSAFE_EVIDENCE_MAX_ANALYSIS_AGE_SECONDS
        if verdict == "unsafe"
        else EVIDENCE_MAX_ANALYSIS_AGE_SECONDS
    )
    if max_age_seconds is None:
        return cap
    return min(max_age_seconds, cap)


def cache_max_age_seconds() -> float:
    """Reuse limit for a cached/recorded analysis: always zero.

    Kept as the single shared definition every former cache
    consumer calls, so no leg can resurrect a reuse window by
    configuration (VT_MAX_ANALYSIS_AGE_DAYS no longer widens it).
    Same-run evidence windows are effective_max_age_seconds(...,
    evidence=True), a separate limit.
    """
    return REUSE_MAX_ANALYSIS_AGE_SECONDS


def parse_cache_entry(
    sha256: str,
    raw: Any,
    *,
    now: float,
    max_age_seconds: float,
) -> ScanResult | None:
    """Validate one portable-cache entry: never trusted, always None.

    A cached verdict is by definition not an analysis started in
    the current run, so no cache entry -- clean, tolerated, unsafe
    or unknown, however fresh or well-formed -- may pass as scan
    evidence (2027-01-01 fresh rule).  The function stays as the
    single choke point every cache consumer (scanner loader,
    report merge, cache export) calls, so each of them drops
    verdict-cache entries instead of perpetuating them; callers
    must start a fresh upload/reanalysis instead.
    """
    del sha256, raw, now, max_age_seconds
    return None


# --- VirusTotal API consumption telemetry (PDCA P-63) -------------------
# The pipeline depends on a single VirusTotal API key with a daily
# quota, but nothing counted consumption across runs, so quota
# exhaustion was only discovered when every pair withheld as unknown.
# Callers that spend API requests record them here; the ledger keeps
# a per-UTC-day total (pruned to the last 31 days) and reports when
# the day crosses the warning threshold.  This is telemetry only: it
# never changes a verdict, and callers treat ledger failures as
# warnings so accounting can never block a release.  Whether to
# provision a spare key remains an owner decision.
VT_API_USAGE_VERSION = 1
VT_API_USAGE_RETENTION_DAYS = 31
# Warn before the commonly provisioned 500-requests/day free quota is
# exhausted; override with VT_DAILY_API_WARN_THRESHOLD.
DEFAULT_VT_DAILY_WARN_THRESHOLD = 400


def vt_daily_warn_threshold() -> int:
    """Daily VT request count at which consumption warns."""
    raw = os.environ.get("VT_DAILY_API_WARN_THRESHOLD", "")
    try:
        value = int(raw)
    except ValueError:
        return DEFAULT_VT_DAILY_WARN_THRESHOLD
    return value if value > 0 else DEFAULT_VT_DAILY_WARN_THRESHOLD


def record_vt_api_usage(
    path: Path | str,
    requests: int,
    *,
    source: str,
    day: str | None = None,
    threshold: int | None = None,
) -> dict[str, Any]:
    """Add ``requests`` to the daily ledger at ``path`` (atomic write).

    Returns ``{"day", "total", "threshold", "over_threshold"}`` for
    the recorded day.  A corrupt existing ledger raises ValueError
    instead of being silently reset -- losing the consumption record
    is exactly the failure this ledger exists to prevent; callers
    log and continue (fail-soft telemetry, fail-closed verdicts are
    unaffected).
    """
    # Callers pass the VT_API_USAGE_PATH environment value verbatim
    # (a str) as well as Path objects; normalise at the entrance so
    # every caller is covered (2026-12-26: the scan path's str died
    # on path.is_file() and the shared ledger silently lost the
    # scan-side consumption).
    if isinstance(path, str) and not path.strip():
        raise ValueError("VT API usage ledger path must not be empty")
    if not isinstance(path, (str, Path)):
        raise TypeError(
            f"VT API usage ledger path must be str or Path, "
            f"got {type(path).__name__}"
        )
    path = Path(path)
    if isinstance(requests, bool) or not isinstance(requests, int) or requests < 0:
        raise ValueError(f"requests must be a non-negative int, got {requests!r}")
    if day is None:
        day = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
    # Validate the day shape; a malformed key would corrupt pruning.
    recorded = datetime.date.fromisoformat(day)
    limit = vt_daily_warn_threshold() if threshold is None else threshold
    days: dict[str, Any] = {}
    last_fold_tag = ""
    fold_history: list = []
    if path.is_file():
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            raise ValueError(
                f"VirusTotal API usage ledger {path} is unreadable: {error}"
            ) from error
        if (
            not isinstance(payload, dict)
            or payload.get("version") != VT_API_USAGE_VERSION
            or not isinstance(payload.get("days"), dict)
        ):
            raise ValueError(
                f"VirusTotal API usage ledger {path} has an unknown shape"
            )
        days = payload["days"]
        if isinstance(payload.get("last_fold_tag"), str):
            last_fold_tag = payload["last_fold_tag"]
        if isinstance(payload.get("fold_history"), list):
            fold_history = payload["fold_history"]
    cutoff = recorded - datetime.timedelta(
        days=VT_API_USAGE_RETENTION_DAYS - 1
    )
    pruned: dict[str, Any] = {}
    for key, value in days.items():
        try:
            parsed = datetime.date.fromisoformat(str(key))
        except ValueError:
            raise ValueError(
                f"VirusTotal API usage ledger {path} has a bad day key {key!r}"
            ) from None
        if parsed >= cutoff:
            pruned[str(key)] = value
    entry = pruned.get(day)
    if not isinstance(entry, dict):
        entry = {"total": 0, "by_source": {}}
    total = entry.get("total")
    by_source = entry.get("by_source")
    if (
        isinstance(total, bool)
        or not isinstance(total, int)
        or total < 0
        or not isinstance(by_source, dict)
    ):
        raise ValueError(
            f"VirusTotal API usage ledger {path} entry for {day} is malformed"
        )
    entry["total"] = total + requests
    previous = by_source.get(source)
    by_source[source] = (
        previous + requests
        if isinstance(previous, int) and not isinstance(previous, bool)
        else requests
    )
    entry["by_source"] = by_source
    pruned[day] = entry
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(
        json.dumps(
            {
                "version": VT_API_USAGE_VERSION,
                "days": pruned,
                **(
                    {"last_fold_tag": last_fold_tag}
                    if last_fold_tag
                    else {}
                ),
                **(
                    {"fold_history": fold_history}
                    if fold_history
                    else {}
                ),
            },
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    temporary.replace(path)
    return {
        "day": day,
        "total": entry["total"],
        "threshold": limit,
        "over_threshold": entry["total"] >= limit,
    }


def markdown_report(results: list[ScanResult]) -> str:
    lines = [
        "",
        "## VirusTotal scan results",
        "",
        (
            "Each file was checked by SHA-256 first and uploaded only when VirusTotal "
            "had no recent existing result. Suspicious detections and confirmed "
            "malicious detections block the release."
        ),
        "",
        "| APK | SHA-256 | Method | Last analysis (UTC) | Reanalyzed | Malicious | Suspicious | Undetected | Result |",
        "| --- | --- | --- | --- | --- | ---: | ---: | ---: | --- |",
    ]
    for result in results:
        label = verdict_label(result)
        escaped_file = result.file.replace("|", r"\|")
        lines.append(
            f"| {escaped_file} | "
            f"[`{result.sha256[:12]}…`]({result.permalink}) | "
            f"{result.method} | "
            f"{time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(result.last_analysis_date)) if result.last_analysis_date else 'unknown'} | "
            f"{str(result.reanalyzed).lower()} | "
            f"{result.malicious} | {result.suspicious} | "
            f"{result.undetected} | {label} |"
        )
    detected_results = [
        result
        for result in results
        if any(
            details.get("category") in {"malicious", "suspicious"}
            for details in result.engines.values()
        )
    ]
    for result in detected_results:
        escaped_file = result.file.replace("|", r"\|")
        lines.extend(
            [
                "",
                f"### Detection details: {escaped_file}",
                "",
                "| Engine | Category | Detection | Method | Engine version | Update |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for engine, details in sorted(result.engines.items()):
            category = str(details.get("category") or "")
            if category not in {"malicious", "suspicious"}:
                continue
            values = [
                engine,
                category,
                str(details.get("result") or ""),
                str(details.get("method") or ""),
                str(details.get("engine_version") or ""),
                str(details.get("engine_update") or ""),
            ]
            escaped = [value.replace("|", r"\|") for value in values]
            lines.append("| " + " | ".join(escaped) + " |")
    return "\n".join(lines) + "\n"
