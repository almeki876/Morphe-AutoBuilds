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


# An "unsafe" (malicious/suspicious) verdict is never reused
# (2026-12-28, Swift Backup): a single-engine false positive
# (Huorong) withheld the app, and reusing that verdict meant a
# vendor retraction could go unnoticed -- re-scanning was a cache
# hit, never a re-analysis.  The 7-day and then 1-day caps still
# served a retracted detection from cache/record until expiry
# (the 19:37 JST build reused a <1-day unsafe cache entry), so
# the reuse limit is zero: every scan/recovery of an unsafe hash
# makes a fresh VirusTotal query and re-analysis.  If the fresh
# analysis is still unsafe the app stays withheld (fail-closed,
# no engine is newly tolerated).  Clean / clean-tolerated keep
# the 90-day limit unchanged.
UNSAFE_MAX_ANALYSIS_AGE_SECONDS = 0
# Same-run report evidence is different from reuse: an unsafe
# row the current run just obtained must survive merge/gate so
# the pair is withheld as malicious with its engine evidence,
# not degraded to unknown.  Unsafe never ships either way, so
# this 1-day evidence window cannot weaken fail-closed; reuse
# across runs is blocked at the cache/record entry points above.
UNSAFE_EVIDENCE_MAX_ANALYSIS_AGE_SECONDS = 86400


def effective_max_age_seconds(
    verdict: object,
    max_age_seconds: float,
    *,
    evidence: bool = False,
) -> float:
    """Freshness limit for one verdict.

    Unsafe reuse limit is zero (always re-analyse); with
    ``evidence=True`` (merge/gate judging this run's report) an
    unsafe row is accepted as withholding evidence for 1 day.
    Never above the configured (clean) limit.
    """
    if verdict == "unsafe":
        cap = (
            UNSAFE_EVIDENCE_MAX_ANALYSIS_AGE_SECONDS
            if evidence
            else UNSAFE_MAX_ANALYSIS_AGE_SECONDS
        )
        return min(max_age_seconds, cap)
    return max_age_seconds


def cache_max_age_seconds() -> float:
    """How old a cached analysis may be before it stops being trusted.

    Mirrors the client's ``VT_MAX_ANALYSIS_AGE_DAYS`` (default 90
    days).  This is the single freshness limit for every cache
    consumer — the scanner's loader, the report merge and the cache
    export all apply it, so an entry one leg would drop cannot be
    perpetuated by another (C5-13).
    """
    try:
        days = float(os.environ.get("VT_MAX_ANALYSIS_AGE_DAYS", "90"))
    except ValueError:
        days = 90.0
    return max(0.0, days) * 86400


def parse_cache_entry(
    sha256: str,
    raw: Any,
    *,
    now: float,
    max_age_seconds: float,
) -> ScanResult | None:
    """Validate one portable-cache entry; return it or ``None``.

    This is the single validation rule for cache entries, shared by
    the scanner's loader, the report merge and the cache export
    (C3-05/C5-13 — the merge/export legs used to accept entries the
    loader would drop).  An entry is valid only when it is a complete
    ScanResult-shaped dict, its ``sha256`` agrees with the key it is
    stored under, its stored verdict recomputes exactly from its own
    counts via :func:`derive_verdict`, and its analysis date is
    present and within the freshness limit.
    """
    if not isinstance(raw, dict):
        return None
    # Audit D6: validate field types explicitly BEFORE deriving
    # anything.  The old code let a list-valued ``engines`` through to
    # derive_verdict, whose .items() raised an uncaught AttributeError
    # and aborted the whole scan/merge/export on one malformed entry.
    count_keys = (
        "malicious", "suspicious", "harmless", "undetected",
        "timeout", "failure", "unsupported", "size",
    )
    for key in count_keys:
        value = raw.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            return None
    engines = raw.get("engines")
    if not isinstance(engines, dict) or any(
        not isinstance(details, dict) for details in engines.values()
    ):
        return None
    date = raw.get("last_analysis_date")
    # A future-dated entry never expires under an age check and, under
    # freshest-wins restore rules, beats every real re-analysis
    # forever.  Reject future dates (beyond a small clock skew),
    # negative dates, and non-numeric dates.
    if (
        isinstance(date, bool)
        or not isinstance(date, (int, float))
        or not 0 <= float(date) <= now + 300
        or now - float(date) > max_age_seconds
    ):
        return None
    try:
        result = ScanResult(
            **{key: raw[key] for key in _SCAN_RESULT_FIELDS}
        )
    except (KeyError, TypeError, ValueError):
        return None
    if result.sha256 != sha256:
        return None
    try:
        derived = derive_verdict(
            malicious=result.malicious,
            suspicious=result.suspicious,
            harmless=result.harmless,
            undetected=result.undetected,
            engines=result.engines,
            failure=result.failure,
            timeout=result.timeout,
        )
    except Exception:
        # Backstop: a validator must never raise on untrusted input.
        return None
    if derived != result.verdict:
        return None
    # HQ2 #19: an inconclusive ("unknown") analysis is not cacheable
    # evidence.  Caching it served the non-verdict for up to the
    # 90-day freshness limit without ever re-querying VirusTotal;
    # dropping it here also forces re-scan of already-poisoned
    # entries on every consumer (loader, merge, export).
    if result.verdict == "unknown":
        return None
    # Unsafe verdicts are never cacheable (reuse limit zero, see
    # UNSAFE_MAX_ANALYSIS_AGE_SECONDS): dropping the entry here
    # forces every cache consumer (loader, merge, export) to make
    # a fresh query/re-analysis instead of serving a
    # possibly-retracted detection, however recent it is.
    if result.verdict == "unsafe":
        return None
    if now - float(date) > effective_max_age_seconds(
        result.verdict, max_age_seconds
    ):
        return None
    return result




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
            {"version": VT_API_USAGE_VERSION, "days": pruned},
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
