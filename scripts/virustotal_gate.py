"""VirusTotal release gate for the integrated release.

The per-app VirusTotal scans judge the *base* APK (before patching).  Until
now nothing on the release path consumed those verdicts: a base APK flagged
malicious or suspicious, or one whose scan never produced a conclusive
result, was still patched, signed and published.

This module is the single place that turns the merged VirusTotal report
(``virustotal_base_results.json``) into a per-app publish decision:

* an app/source pair is publishable only when every scanned base APK file
  for that pair has a passing verdict (``clean`` or ``clean-tolerated`` —
  RC7-01: a single tolerated low-confidence detection still ships, but
  under its distinct verdict) and no scan failure was recorded for
  the pair;
* anything else (malicious, suspicious, any other non-clean verdict, a
  recorded scan failure, or no result at all) excludes exactly that pair
  from the integrated release.  The rest of the release proceeds.

The exclusions are written to ``virustotal_exclusions.json`` so the release
notes, the release-details tree and ``scripts/report_virustotal_exclusions.py``
(issue reporting) all describe the same decision.

Standard library only: this runs inside the Create Integrated Release job,
whose Python setup does not install third-party dependencies.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping

from scripts.virustotal_report import (
    cache_max_age_seconds,
    derive_verdict,
    inspect_tolerated_pup,
    is_passing_verdict,
    tolerated_engines,
)


EXCLUSIONS_VERSION = 1
DEFAULT_EXCLUSIONS_PATH = Path("virustotal_exclusions.json")

# Base-APK files are named "{app}-{source}-{arch}{suffix}" (see
# scripts/download_apks.py).  Matching a pair by the bare
# "{app}-{source}-" prefix cross-attributes pairs whose source is a
# prefix of another source ("ajstrick81" vs "ajstrick81-clone", both
# live for prime-video-android-tv): the plain build inherited the
# clone's verdicts, and a missing scan for the plain build was masked
# by the clone's clean one.  Requiring a known arch token right after
# the pair prefix makes the match source-exact.
KNOWN_ARCH_TOKENS = ("arm64-v8a", "armeabi-v7a", "x86_64", "x86", "universal")


def file_matches_pair(filename: str, app_name: str, source: str) -> bool:
    """True when a scanned base-APK file name belongs to exactly this pair."""
    prefix = pair_prefix(app_name, source)
    if not filename.startswith(prefix):
        return False
    remainder = filename[len(prefix):]
    return any(
        remainder == token or remainder.startswith(f"{token}.")
        for token in KNOWN_ARCH_TOKENS
    )


# Final (patched) APK files are named "{app}-{arch}-{source}-v{version}.apk"
# (the release-asset name in src/__main__.py), so unlike base files they
# carry no "{app}-{source}-" prefix to match on.  This pattern is the
# same shape as ASSET_RE in scripts/generate_direct_download_md.py — a
# test keeps the two in sync — and attributes a final-scan result to
# its (app, source) pair for display (the release body's per-app
# verdicts).  It is NOT a gate decision: the final gate attributes by
# exact file name + SHA-256 (compute_final_exclusions).
FINAL_APK_RE = re.compile(
    r"^(?P<app>.+?)-(?P<arch>universal|arm64-v8a|armeabi-v7a|x86_64|x86)-"
    r"(?P<source>.+?)-v(?P<version>.+)\.apk$",
    re.IGNORECASE,
)


def final_file_pair(filename: str) -> tuple[str, str] | None:
    """(app, source) for a final-APK file name, or None when unparsable."""
    match = FINAL_APK_RE.match(filename)
    if not match:
        return None
    return (match.group("app"), match.group("source"))


def _count(item: dict[str, Any], key: str) -> int:
    try:
        return int(item.get(key) or 0)
    except (TypeError, ValueError):
        return 0


_COUNT_KEYS = (
    "malicious",
    "suspicious",
    "harmless",
    "undetected",
    "failure",
    "timeout",
)


def _counts_parseable(item: dict[str, Any]) -> bool:
    """True when every *present* count field is an integer value.

    ``_count`` coerces an unparseable value to 0, which is fine for
    display sums but poisonous for the verdict itself: an item with
    ``malicious="x"`` and a valid ``harmless`` count would recompute
    as ``clean`` and ship (RC-C V-A1).  A count that is present but
    not a number means the scan evidence itself is corrupt, so the
    item must not be able to derive a clean verdict.
    """
    for key in _COUNT_KEYS:
        if key not in item or item.get(key) is None:
            continue
        try:
            int(item[key])
        except (TypeError, ValueError):
            return False
    return True


def _effective_verdict(item: dict[str, Any]) -> str:
    """A report item's verdict, recomputed — never the stored string.

    Audit D2 note: freshness is enforced where results ENTER the
    pipeline — the scanner reanalyzes stale entries and its former
    "stale fallback" (returning the old verdict on reanalysis
    timeout) was removed in favour of a fail-closed error; the cache
    loader and the report merge both drop expired entries.  The gate
    deliberately does not re-apply a second freshness rule: a
    report's verdicts must not change with the wall clock between
    merge and gate.
    """
    if not _counts_parseable(item):
        return "unknown"
    engines = item.get("engines")
    return derive_verdict(
        malicious=_count(item, "malicious"),
        suspicious=_count(item, "suspicious"),
        harmless=_count(item, "harmless"),
        undetected=_count(item, "undetected"),
        engines=engines if isinstance(engines, dict) else {},
        failure=_count(item, "failure"),
        timeout=_count(item, "timeout"),
    )


def _descriptive_verdict(item: dict[str, Any]) -> str:
    """The verdict recorded for a withheld pair, in report vocabulary.

    The gate decision itself uses :func:`derive_verdict`'s
    clean/clean-tolerated/unsafe/unknown, but the exclusions file and
    the release notes distinguish *why* a pair was unsafe, so map an
    unsafe item back to "malicious"/"suspicious" from its counts.
    (A clean-tolerated item passes the gate and never reaches this
    function as a non-clean item.)
    """
    derived = _effective_verdict(item)
    if derived == "unsafe":
        if _count(item, "malicious") > 0:
            return "malicious"
        if _count(item, "suspicious") > 0:
            return "suspicious"
        # Unsafe only because of engine-level detections, with no
        # malicious/suspicious counts to describe it: the exclusions
        # vocabulary is malicious/suspicious/unknown, so map the
        # undescribable case to "unknown" instead of leaking the
        # internal "unsafe" (AO-SCR-09).
        return "unknown"
    return derived


@dataclass
class Exclusion:
    """One app/source pair withheld from the integrated release."""

    app_name: str
    source: str
    verdict: str
    reason: str
    base_files: list[str] = field(default_factory=list)
    # Final (patched) APK file names this exclusion rests on.  Kept
    # separate from base_files: the two name different files, and the
    # release notes / exclusion reporter render base_files as base-APK
    # evidence.  Consumers that only know base_files/apk_files ignore
    # this key.
    final_files: list[str] = field(default_factory=list)
    malicious: int = 0
    suspicious: int = 0
    sha256: list[str] = field(default_factory=list)
    permalinks: list[str] = field(default_factory=list)
    failures: list[str] = field(default_factory=list)
    apk_files: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def pair_prefix(app_name: str, source: str) -> str:
    """Base-APK file prefix for a pair, matching generate_release_details."""
    return f"{app_name}-{source}-"


def load_report(path: Path) -> dict[str, Any] | None:
    """Return the merged VirusTotal payload, or None when unavailable."""
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        print(f"virustotal_gate: could not load report {path}: {error}", file=sys.stderr)
        return None
    return payload if isinstance(payload, dict) else None


def expected_base_files(
    base_inputs_root: Path,
) -> dict[tuple[str, str], list[str]]:
    """Expected base-APK file names per pair, from base-input manifests.

    Each download job writes a ``manifest.json`` (app_name, source,
    arch, version, path) next to its base file, and the manifests are
    collected into the release job.  Enumerating them gives the base
    gate the pair's *complete* expected file set (C5-03): without it
    the gate only sees the files the scanner happened to report, so
    one clean file could mask a second file that was never scanned.
    Pairs with no manifest are absent from the result and fall back
    to the report-only matching in :func:`compute_exclusions`.
    """
    found: dict[tuple[str, str], list[str]] = {}
    if not base_inputs_root.is_dir():
        return found
    for path in sorted(base_inputs_root.rglob("manifest.json")):
        try:
            manifest = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            print(
                f"::warning::Skipping unreadable base-input manifest "
                f"{path}: {error}",
                flush=True,
            )
            continue
        if not isinstance(manifest, dict):
            continue
        app_name = str(manifest.get("app_name") or "")
        source = str(manifest.get("source") or "")
        name = Path(str(manifest.get("path") or "")).name
        if not app_name or not source or not name:
            continue
        names = found.setdefault((app_name, source), [])
        if name not in names:
            names.append(name)
    return found


def expected_base_hashes(
    base_inputs_root: Path,
) -> dict[tuple[str, str], dict[str, str]]:
    """Expected base-APK SHA-256 digests per pair, from the manifests.

    Audit B-04: the base gate's pair attribution used to be
    name-based only.  Manifests that record ``sha256`` (written by
    the download leg) let the gate require that a scan entry's
    recorded hash equals the hash of the file that was downloaded.
    Manifests without a hash simply contribute nothing here.
    """
    hashes: dict[tuple[str, str], dict[str, str]] = {}
    if not base_inputs_root.is_dir():
        return hashes
    for path in sorted(base_inputs_root.rglob("manifest.json")):
        try:
            manifest = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(manifest, dict):
            continue
        app_name = str(manifest.get("app_name") or "")
        source = str(manifest.get("source") or "")
        name = Path(str(manifest.get("path") or "")).name
        sha256 = str(manifest.get("sha256") or "").casefold()
        if not app_name or not source or not name:
            continue
        if len(sha256) != 64 or any(
            char not in "0123456789abcdef" for char in sha256
        ):
            continue
        hashes.setdefault((app_name, source), {})[name] = sha256
    return hashes


def compute_exclusions(
    payload: dict[str, Any],
    pairs: Iterable[tuple[str, str]],
    *,
    expected_files: Mapping[tuple[str, str], Iterable[str]] | None = None,
    expected_hashes: Mapping[tuple[str, str], Mapping[str, str]] | None = None,
) -> list[Exclusion]:
    """Decide which of ``pairs`` must be withheld, given a merged VT report.

    When ``expected_files`` enumerates a pair's base files (see
    :func:`expected_base_files`), every expected file must have its
    own clean scan entry: a file with no entry and no recorded
    failure withholds the pair (C5-03).  Pairs absent from
    ``expected_files`` keep the report-only behaviour.
    """
    results = payload.get("results")
    if not isinstance(results, list):
        results = []
    failures = payload.get("failures")
    if not isinstance(failures, list):
        failures = []

    exclusions: list[Exclusion] = []
    for app_name, source in pairs:
        matched = [
            item
            for item in results
            if isinstance(item, dict)
            and file_matches_pair(
                str(item.get("file") or ""), app_name, source
            )
        ]
        matched_failures = [
            str(item)
            for item in failures
            if isinstance(item, str)
            and file_matches_pair(item, app_name, source)
        ]
        unscanned: list[str] = []
        hash_mismatched: list[str] = []
        if expected_files is not None:
            pair_hashes = (
                expected_hashes.get((app_name, source)) or {}
                if expected_hashes is not None
                else {}
            )
            for name in expected_files.get((app_name, source)) or []:
                name = str(name)
                # Audit D9: the existence check is restricted to this
                # pair's own matched results (same file_matches_pair
                # machinery), not to any result in the whole report.
                entries = [
                    item
                    for item in matched
                    if str(item.get("file") or "") == name
                ]
                has_entry = bool(entries)
                has_failure = any(
                    isinstance(item, str)
                    and _failure_names_file(item, name)
                    for item in failures
                )
                if not has_entry and not has_failure:
                    unscanned.append(name)
                # Audit B-04: when the manifest recorded the file's
                # hash, at least one entry for it must carry that
                # exact hash; a same-named entry for different bytes
                # is not scan evidence for this file.
                want_hash = pair_hashes.get(name)
                if want_hash and entries and not any(
                    str(item.get("sha256") or "").casefold() == want_hash
                    for item in entries
                ):
                    hash_mismatched.append(name)
        if not matched and not matched_failures and not unscanned:
            exclusions.append(
                Exclusion(
                    app_name=app_name,
                    source=source,
                    verdict="unknown",
                    reason=(
                        "No VirusTotal scan result was recorded for this "
                        "app's base APK, so it cannot be published as scanned."
                    ),
                )
            )
            continue

        non_clean = [
            item for item in matched if not is_passing_verdict(_effective_verdict(item))
        ]
        if non_clean or matched_failures or unscanned or hash_mismatched:
            verdict = (
                _descriptive_verdict(non_clean[0]) if non_clean else "unknown"
            )
            reasons: list[str] = []
            if non_clean:
                reasons.append(
                    "VirusTotal did not return a passing verdict for "
                    f"the base APK (verdict: {verdict})."
                )
            if matched_failures:
                reasons.append(
                    "The VirusTotal scan could not be completed for this "
                    "app's base APK."
                )
            if unscanned:
                reasons.append(
                    "No VirusTotal scan result was recorded for "
                    f"{', '.join(unscanned)}."
                )
            if hash_mismatched:
                reasons.append(
                    "The VirusTotal scan result for "
                    f"{', '.join(hash_mismatched)} does not match the "
                    "SHA-256 recorded for the downloaded base file."
                )
            exclusions.append(
                Exclusion(
                    app_name=app_name,
                    source=source,
                    verdict=verdict,
                    reason=" ".join(reasons),
                    base_files=[
                        str(item.get("file") or "") for item in matched
                    ],
                    malicious=sum(
                        _count(item, "malicious") for item in matched
                    ),
                    suspicious=sum(
                        _count(item, "suspicious") for item in matched
                    ),
                    sha256=[
                        str(item.get("sha256") or "") for item in matched
                    ],
                    permalinks=[
                        str(item.get("permalink") or "") for item in matched
                    ],
                    failures=matched_failures,
                )
            )
    return exclusions


class FinalReportError(RuntimeError):
    """A final-scan report that cannot be trusted as gate evidence."""


def load_final_report(path: Path) -> dict[str, Any]:
    """Parse the final-scan report strictly; any defect raises.

    The final gate withholds APKs from a published release, so a
    report that cannot be read, is not a JSON object, or whose
    ``results``/``failures`` are not lists — or that holds a result
    entry with no file name — must fail loudly here.  It must never
    degrade to "no evidence" (which the base gate's ``load_report``
    returns as None and then withholds everything — the wrong
    direction here, since create_release has already decided the scan
    ran) and never let a malformed entry pass as clean.
    """
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as error:
        raise FinalReportError(
            f"Final VirusTotal report {path} is missing."
        ) from error
    except (OSError, json.JSONDecodeError) as error:
        raise FinalReportError(
            f"Final VirusTotal report {path} is unreadable: {error}"
        ) from error
    if not isinstance(payload, dict):
        raise FinalReportError(
            f"Final VirusTotal report {path} is not a JSON object."
        )
    results = payload.get("results")
    failures = payload.get("failures")
    if not isinstance(results, list):
        raise FinalReportError(
            f"Final VirusTotal report {path} has no results list."
        )
    if not isinstance(failures, list):
        raise FinalReportError(
            f"Final VirusTotal report {path} has no failures list."
        )
    for item in results:
        if not isinstance(item, dict) or not str(item.get("file") or ""):
            raise FinalReportError(
                f"Final VirusTotal report {path} has a result entry "
                "with no file name."
            )
    for item in failures:
        if not isinstance(item, str):
            raise FinalReportError(
                f"Final VirusTotal report {path} has a non-string "
                "failure entry."
            )
    return payload


def _failure_names_file(failure: str, filename: str) -> bool:
    """True when a scan-failure string names this final APK file.

    Failures are recorded by the scanner as ``"<file>: <detail>"``.
    The ``":"`` guard keeps ``YouTube.apk`` from matching a failure
    for ``YouTube.apk2``.
    """
    return failure == filename or failure.startswith(f"{filename}:")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _final_apk_hashes(
    artifact_root: Path, app_name: str, source: str
) -> dict[str, str | None]:
    """SHA-256 of each final APK of a pair, keyed by file name.

    The value is ``None`` when two files in the pair's artifact tree
    share a basename but differ in bytes: the scanner identifies
    results by basename too, so such a name cannot be attributed to
    one set of bytes and must not be trusted (C5-02).
    """
    artifact = artifact_root / f"apk-{app_name}-{source}"
    hashes: dict[str, str | None] = {}
    if not artifact.is_dir():
        return hashes
    for path in sorted(artifact.rglob("*.apk")):
        digest = _sha256_file(path)
        if path.name in hashes and hashes[path.name] != digest:
            hashes[path.name] = None
        else:
            hashes[path.name] = digest
    return hashes


def compute_final_exclusions(
    payload: dict[str, Any],
    pairs: Iterable[tuple[str, str]],
    *,
    artifact_root: Path,
    base_payload: dict[str, Any] | None = None,
    inspections_out: list[dict[str, Any]] | None = None,
) -> list[Exclusion]:
    """Decide which of ``pairs`` the final (patched-APK) scan withholds.

    The final scan reports one ScanResult-shaped item per final APK
    file, so a pair is matched by its final APK file names
    (:func:`release_apk_names`), not by the base-APK prefix rule: the
    final file names carry no app/source prefix to match on.  A pair
    is withheld when any of its final APKs has a non-clean recomputed
    verdict, when a scan failure names one of its files, or when any
    of its files has no final-scan entry at all (fail closed).  A pair
    with no final APK in the artifact tree at all is withheld too:
    its final files cannot be verified.

    Attribution is by SHA-256, not by name alone (C5-02): an entry
    only counts for a file when its recorded ``sha256`` equals the
    hash of the bytes actually in the artifact tree, so a same-name
    replacement cannot inherit a clean verdict.  When the report
    holds several entries for one file, the worst verdict wins —
    the old first-entry-wins collapse could let a clean duplicate
    mask a malicious one.
    """
    results = payload.get("results")
    if not isinstance(results, list):
        results = []
    failures = payload.get("failures")
    if not isinstance(failures, list):
        failures = []
    by_file: dict[str, list[dict[str, Any]]] = {}
    for item in results:
        if isinstance(item, dict) and str(item.get("file") or ""):
            by_file.setdefault(str(item.get("file")), []).append(item)

    exclusions: list[Exclusion] = []
    for app_name, source in pairs:
        expected = release_apk_names(artifact_root, app_name, source)
        if not expected:
            exclusions.append(
                Exclusion(
                    app_name=app_name,
                    source=source,
                    verdict="unknown",
                    reason=(
                        "No final APK was found for this app, so no "
                        "final VirusTotal scan result exists for it."
                    ),
                )
            )
            continue
        actual_hashes = _final_apk_hashes(artifact_root, app_name, source)
        matched_failures = [
            failure
            for failure in failures
            if isinstance(failure, str)
            and any(
                _failure_names_file(failure, name) for name in expected
            )
        ]

        def failure_named(name: str) -> bool:
            return any(
                _failure_names_file(failure, name)
                for failure in matched_failures
            )

        matched: list[dict[str, Any]] = []
        unscanned: list[str] = []
        mismatched: list[str] = []
        for name in expected:
            actual = actual_hashes.get(name)
            candidates = [
                item
                for item in by_file.get(name, [])
                if actual is not None
                and str(item.get("sha256") or "") == actual
            ]
            if candidates:
                # Worst verdict wins among hash-verified duplicates.
                non_clean_candidates = [
                    item
                    for item in candidates
                    if not is_passing_verdict(_effective_verdict(item))
                ]
                matched.append(
                    non_clean_candidates[0]
                    if non_clean_candidates
                    else candidates[0]
                )
            elif failure_named(name):
                continue
            elif by_file.get(name) or actual is None:
                # Entries exist but none matches the actual bytes
                # (or the name is ambiguous in the tree): the scan
                # evidence cannot be trusted for this file.
                mismatched.append(name)
            else:
                unscanned.append(name)
        non_clean = [
            item for item in matched if not is_passing_verdict(_effective_verdict(item))
        ]
        # Detailed inspection before tolerating a sole AhnLab-V3
        # generic PUP detection (owner instruction 2026-12-11):
        # compare against the base APK, check every other engine and
        # the detection shape, record the evidence, and withhold
        # unless it is an isolated generic PUP with a clean base and
        # no corroboration.
        inspection_failures: list[str] = []
        for item in matched:
            if _effective_verdict(item) != "clean-tolerated":
                continue
            if "AhnLab-V3" not in tolerated_engines(item.get("engines")):
                continue
            base_items = [
                entry
                for entry in ((base_payload or {}).get("results") or [])
                if isinstance(entry, dict)
                and file_matches_pair(
                    str(entry.get("file") or ""), app_name, source
                )
            ]
            evidence = inspect_tolerated_pup(item, base_items)
            evidence = {
                "app_name": app_name,
                "source": source,
                "file": str(item.get("file") or ""),
                "sha256": str(item.get("sha256") or ""),
                "permalink": str(item.get("permalink") or ""),
                **evidence,
            }
            if inspections_out is not None:
                inspections_out.append(evidence)
            print(
                "VirusTotal detailed inspection "
                f"{app_name} ({source}) {evidence['file']}: "
                f"engine={evidence['engine']} "
                f"detection={evidence['detection']} "
                f"category={evidence['category']} "
                f"completed={evidence['engines_completed']} "
                f"base={evidence['base_verdicts']} "
                f"tolerated={evidence['tolerated']}"
                + (
                    "; failed: " + "; ".join(evidence["failed_checks"])
                    if evidence["failed_checks"] else ""
                ),
                flush=True,
            )
            if not evidence["tolerated"]:
                inspection_failures.append(
                    str(item.get("file") or "")
                    + " ("
                    + "; ".join(evidence["failed_checks"])
                    + ")"
                )
        if inspection_failures:
            non_clean = non_clean or matched[:1]
        if non_clean or matched_failures or unscanned or mismatched:
            verdict = (
                "unsafe"
                if inspection_failures
                else _descriptive_verdict(non_clean[0])
                if non_clean
                else "unknown"
            )
            reasons: list[str] = []
            if inspection_failures:
                reasons.append(
                    "Detailed inspection of the tolerated-detection "
                    "candidate did not confirm an isolated generic "
                    "PUP false positive for "
                    + ", ".join(inspection_failures)
                    + "."
                )
            elif non_clean:
                reasons.append(
                    "VirusTotal did not return a passing verdict for "
                    f"the final (patched) APK (verdict: {verdict})."
                )
            if matched_failures:
                reasons.append(
                    "The final VirusTotal scan could not be completed "
                    "for this app's final APK."
                )
            if unscanned:
                reasons.append(
                    "No final VirusTotal scan result was recorded for "
                    f"{', '.join(unscanned)}."
                )
            if mismatched:
                reasons.append(
                    "The final VirusTotal scan result for "
                    f"{', '.join(mismatched)} does not match the "
                    "APK's SHA-256, so it cannot be trusted for "
                    "this file."
                )
            exclusions.append(
                Exclusion(
                    app_name=app_name,
                    source=source,
                    verdict=verdict,
                    reason=" ".join(reasons),
                    final_files=[
                        str(item.get("file") or "") for item in matched
                    ],
                    malicious=sum(
                        _count(item, "malicious") for item in matched
                    ),
                    suspicious=sum(
                        _count(item, "suspicious") for item in matched
                    ),
                    sha256=[
                        str(item.get("sha256") or "") for item in matched
                    ],
                    permalinks=[
                        str(item.get("permalink") or "") for item in matched
                    ],
                    failures=matched_failures,
                )
            )
    return exclusions


def merge_exclusions(
    base: list[Exclusion], final: list[Exclusion]
) -> list[Exclusion]:
    """Merge base-gate and final-gate exclusions into one decision list.

    A pair withheld by both gates appears once, so
    ``virustotal_exclusions.json`` stays the single record the release
    notes, the rebuild job and the persist leg all read.  The base
    entry's evidence (base files, base hashes) is kept; the final
    verdict is adopted only when the base verdict carries no
    information (``"unknown"``), in which case the final counts come
    with it; reasons, final file names and failures are combined.
    """
    merged = list(base)
    by_pair = {(item.app_name, item.source): item for item in merged}
    for item in final:
        existing = by_pair.get((item.app_name, item.source))
        if existing is None:
            merged.append(item)
            by_pair[(item.app_name, item.source)] = item
            continue
        if existing.verdict == "unknown" and item.verdict != "unknown":
            existing.verdict = item.verdict
            existing.malicious = item.malicious
            existing.suspicious = item.suspicious
        if item.reason and item.reason not in existing.reason:
            existing.reason = f"{existing.reason} {item.reason}".strip()
        for name in item.final_files:
            if name not in existing.final_files:
                existing.final_files.append(name)
        for failure in item.failures:
            if failure not in existing.failures:
                existing.failures.append(failure)
    return merged


def _gate_pairs(
    artifact_root: Path, report_root: Path
) -> list[tuple[str, str]]:
    """Pairs a gate must evaluate: build reports, unioned with the matrix.

    The pair set only contains pairs whose build-report JSON parsed
    and said "success".  A pair that was built (its APKs are in the
    artifact tree and it was in the expected matrix) but whose report
    is missing or corrupt would otherwise never be evaluated and
    would be published ungated.
    """
    pairs = successful_pairs_from_reports(report_root)
    matrix_pairs = successful_pairs_from_matrix(artifact_root)
    if matrix_pairs is None:
        # EXPECTED_MATRIX unset: the union is inactive and a pair
        # whose build report is missing/corrupt will not be gated.
        # That must never be silent (AO-SCR-01) — the workflow is
        # responsible for supplying the variable to this step.
        print(
            "::warning::EXPECTED_MATRIX is not set; the VirusTotal "
            "gate's fail-closed matrix union is INACTIVE. Pairs "
            "whose build reports are missing will not be evaluated.",
            flush=True,
        )
    if matrix_pairs:
        seen = set(pairs)
        for pair in matrix_pairs:
            if pair not in seen:
                seen.add(pair)
                pairs.append(pair)
    return pairs


def _prune_excluded(
    exclusions: list[Exclusion],
    *,
    artifact_root: Path,
    release_dir: Path,
) -> None:
    """Delete the excluded pairs' APKs from ``release_dir`` (local only).

    Fail closed on attribution failure (2026-12-11 recovery run
    48714391838): collect landed every APK in all-apks/unattributed/
    because build-results was missing from its --only list, so
    release_apk_names found nothing, apk_files stayed empty, and the
    gate displayed all 8 pairs excluded while deleting none -- the
    APKs published ungated.  When the artifact tree cannot name a
    pair's files, fall back to the shipped-name pattern
    ``<app>-<arch>-<source>-v...apk`` in release_dir itself, and
    record what was actually pruned so display matches action.
    """
    for exclusion in exclusions:
        exclusion.apk_files = release_apk_names(
            artifact_root, exclusion.app_name, exclusion.source
        )
        if not exclusion.apk_files and release_dir.is_dir():
            prefix = f"{exclusion.app_name}-"
            marker = f"-{exclusion.source}-"
            exclusion.apk_files = sorted(
                path.name
                for path in release_dir.glob("*.apk")
                if path.name.startswith(prefix) and marker in path.name
            )
            if exclusion.apk_files:
                print(
                    "::warning::VirusTotal gate attribution failed for "
                    f"{exclusion.app_name} ({exclusion.source}); pruned "
                    "by shipped-name pattern instead: "
                    + ", ".join(exclusion.apk_files),
                    flush=True,
                )
        for name in exclusion.apk_files:
            target = release_dir / name
            if target.is_file():
                target.unlink()
                print(
                    "VirusTotal gate: withheld "
                    f"{exclusion.app_name} ({exclusion.source}) asset {name} "
                    f"(verdict: {exclusion.verdict})",
                    flush=True,
                )
        print(
            "::warning::VirusTotal gate excluded "
            f"{exclusion.app_name} ({exclusion.source}): {exclusion.reason}",
            flush=True,
        )


def _sweep_unattributed(release_dir: Path, allowed: set[str]) -> list[str]:
    """Delete release_dir APKs no gated pair can claim (fail closed).

    An APK that cannot be attributed to a pair the gate evaluated
    must never publish: attribution failure is a per-leg exclusion,
    not a pass.  Returns the pruned names.
    """
    pruned: list[str] = []
    if not release_dir.is_dir():
        return pruned
    for path in sorted(release_dir.glob("*.apk")):
        if path.name in allowed:
            continue
        path.unlink()
        pruned.append(path.name)
        print(
            "::warning::VirusTotal gate withheld unattributed APK "
            f"{path.name}: no gated pair claims it, so no scan "
            "verdict covers it.",
            flush=True,
        )
    return pruned

def unknown_exclusions(pairs: Iterable[tuple[str, str]]) -> list[Exclusion]:
    """Exclusions for the case where the merged VT report itself is absent."""
    return [
        Exclusion(
            app_name=app_name,
            source=source,
            verdict="unknown",
            reason=(
                "The merged VirusTotal report was not available in the "
                "release job, so no scan verdict exists for this app."
            ),
        )
        for app_name, source in pairs
    ]


def successful_pairs_from_matrix(
    artifact_root: Path | None = None,
) -> list[tuple[str, str]] | None:
    """Mirror release_notes._successful_release_matrix using EXPECTED_MATRIX.

    Returns None when EXPECTED_MATRIX is not set (outside release CI).
    """
    raw = os.environ.get("EXPECTED_MATRIX", "").strip()
    if not raw:
        return None
    expected = json.loads(raw)
    if not isinstance(expected, list):
        raise ValueError("EXPECTED_MATRIX must be a JSON array")
    root = artifact_root or Path(os.environ.get("ARTIFACT_ROOT", "all-apks"))
    pairs: list[tuple[str, str]] = []
    for item in expected:
        if (
            not isinstance(item, dict)
            or not item.get("app_name")
            or not item.get("source")
        ):
            continue
        artifact = root / f"apk-{item['app_name']}-{item['source']}"
        if artifact.is_dir() and any(artifact.rglob("*.apk")):
            pairs.append((str(item["app_name"]), str(item["source"])))
    return pairs


def successful_pairs_from_reports(report_root: Path) -> list[tuple[str, str]]:
    """Successful (app, source) pairs from per-app build report JSON files."""
    pairs: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    if not report_root.is_dir():
        return pairs
    for path in sorted(report_root.rglob("*.json")):
        try:
            report = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            # Never silent (RC-C V-A3): a dropped report removes the
            # pair from the gate's set; in CI the EXPECTED_MATRIX union
            # re-adds it, but the loss must be visible either way.
            print(
                f"::warning::Skipping unreadable build report {path}: "
                f"{error}. Its pair is gated only via the matrix union.",
                flush=True,
            )
            continue
        if not isinstance(report, dict) or report.get("status") != "success":
            continue
        if (
            report.get("lifecycle_status") == "success_partial"
            or report.get("fully_applied") is False
        ):
            # Withheld partial build: not a successful pair for the
            # viability count or the VT gate set.
            continue
        app = str(report.get("app_name") or "")
        source = str(report.get("source") or "")
        if app and source and (app, source) not in seen:
            seen.add((app, source))
            pairs.append((app, source))
    return pairs


def release_apk_names(
    artifact_root: Path, app_name: str, source: str
) -> list[str]:
    """File names of the built APKs for one pair inside the artifact tree."""
    artifact = artifact_root / f"apk-{app_name}-{source}"
    if not artifact.is_dir():
        return []
    return sorted({path.name for path in artifact.rglob("*.apk")})


def write_exclusions(
    path: Path,
    exclusions: list[Exclusion],
    *,
    release_tag: str = "",
) -> None:
    payload = {
        "version": EXCLUSIONS_VERSION,
        "release_tag": release_tag,
        "exclusions": [item.to_dict() for item in exclusions],
    }
    temporary = path.with_name(f".{path.name}.part")
    temporary.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    temporary.replace(path)


class ExclusionsError(RuntimeError):
    """An exclusions file that a fail-closed consumer cannot trust."""


def load_exclusions(
    path: Path, *, expected_tag: str = "", strict: bool = False
) -> list[dict[str, Any]]:
    """Read back a written exclusions file; missing file means no exclusions.

    When ``expected_tag`` is given, a file recorded for a *different*
    release is not applied: silently reusing another release's
    exclusions would withhold (or fail to withhold) the wrong apps.

    With ``strict=True`` the lenient collapses above are errors
    instead (RC-C V-A2 / RC-E E-VT-4): a missing, corrupt, malformed
    or tag-mismatched file raises :class:`ExclusionsError`, because
    for state advancement "could not read the exclusions" must never
    be indistinguishable from "there were no exclusions" — the gate
    always writes this file during create-release, so its absence or
    corruption in the persist snapshot is an anomaly, not a state.
    """
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        if strict:
            raise ExclusionsError(
                f"Exclusions file {path} is missing; the VirusTotal "
                "gate always writes one during create-release, so its "
                "absence means the persist snapshot is incomplete."
            ) from None
        print(f"virustotal_gate: exclusions file {path} missing; treating as no exclusions", file=sys.stderr)
        return []
    except (OSError, json.JSONDecodeError) as error:
        if strict:
            raise ExclusionsError(
                f"Exclusions file {path} is unreadable: {error}"
            ) from error
        print(f"virustotal_gate: exclusions file {path} unreadable ({error}); treating as no exclusions", file=sys.stderr)
        return []
    if not isinstance(payload, dict):
        if strict:
            raise ExclusionsError(
                f"Exclusions file {path} is not a JSON object."
            )
        print(f"virustotal_gate: exclusions file {path} is not a JSON object; treating as no exclusions", file=sys.stderr)
        return []
    if expected_tag:
        recorded = str(payload.get("release_tag") or "")
        if recorded != expected_tag:
            if strict:
                raise ExclusionsError(
                    f"Exclusions file {path} belongs to release "
                    f"{recorded or '<unknown>'}, not {expected_tag}."
                )
            print(
                f"::warning::Ignoring exclusions file {path}: it belongs "
                f"to release {recorded or '<unknown>'}, not {expected_tag}.",
                flush=True,
            )
            return []
    items = payload.get("exclusions")
    if not isinstance(items, list):
        if strict:
            raise ExclusionsError(
                f"Exclusions file {path} has no exclusions list."
            )
        return []
    return [item for item in items if isinstance(item, dict)]


def apply_exclusions(
    exclusions: list[Exclusion],
    *,
    artifact_root: Path,
    release_dir: Path,
    exclusions_path: Path = DEFAULT_EXCLUSIONS_PATH,
    release_tag: str = "",
) -> list[Exclusion]:
    """Remove the excluded pairs' APKs from ``release_dir`` and record them."""
    _prune_excluded(exclusions, artifact_root=artifact_root, release_dir=release_dir)
    write_exclusions(exclusions_path, exclusions, release_tag=release_tag)
    return exclusions


def enforce_final_gate(
    *,
    final_payload: dict[str, Any],
    artifact_root: Path,
    report_root: Path,
    release_dir: Path,
    exclusions_path: Path = DEFAULT_EXCLUSIONS_PATH,
    release_tag: str = "",
    pairs: list[tuple[str, str]] | None = None,
    existing_exclusions: list[Exclusion] | None = None,
    base_payload: dict[str, Any] | None = None,
    inspections_path: Path = Path("virustotal_inspections.json"),
) -> list[Exclusion]:
    """Apply the final-scan gate and merge its decision with the base gate's.

    Only the final gate's own exclusions are pruned here — the base
    gate already pruned its pairs — but the file written is the
    MERGED (base + final) decision, so ``virustotal_exclusions.json``
    stays the single record of what was withheld from this release.
    """
    if pairs is None:
        pairs = _gate_pairs(artifact_root, report_root)
    inspections: list[dict[str, Any]] = []
    final = compute_final_exclusions(
        final_payload,
        pairs,
        artifact_root=artifact_root,
        base_payload=base_payload,
        inspections_out=inspections,
    )
    # Evidence record for every detailed inspection, tolerated or
    # withheld, so the decision is auditable after the run.
    temporary = inspections_path.with_name(
        f".{inspections_path.name}.part"
    )
    temporary.write_text(
        json.dumps(
            {"release_tag": release_tag, "inspections": inspections},
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    temporary.replace(inspections_path)
    merged = merge_exclusions(list(existing_exclusions or []), final)
    _prune_excluded(final, artifact_root=artifact_root, release_dir=release_dir)
    withheld = {(item.app_name, item.source) for item in merged}
    _sweep_unattributed(
        release_dir,
        {
            name
            for pair in pairs
            if pair not in withheld
            for name in release_apk_names(artifact_root, pair[0], pair[1])
        },
    )
    write_exclusions(exclusions_path, merged, release_tag=release_tag)
    return merged


def _provenance_mismatch(payload: dict[str, Any], release_tag: str) -> bool:
    """True when a report's provenance contradicts this run/release.

    Only contradictions count: a missing provenance (older report
    shape) or an unset local run id cannot be checked and does not
    block — the final-APK gate applies the strict rule.
    """
    provenance = payload.get("provenance")
    if not isinstance(provenance, dict):
        return False
    recorded_tag = str(provenance.get("release_tag") or "")
    if recorded_tag and release_tag and recorded_tag != release_tag:
        return True
    recorded_run = str(provenance.get("run_id") or "")
    current_run = os.environ.get("GITHUB_RUN_ID", "").strip()
    if recorded_run and current_run and recorded_run != current_run:
        return True
    return False


def enforce_release_gate(
    *,
    vt_report: Path,
    artifact_root: Path,
    report_root: Path,
    release_dir: Path,
    exclusions_path: Path = DEFAULT_EXCLUSIONS_PATH,
    release_tag: str = "",
    pairs: list[tuple[str, str]] | None = None,
    base_inputs_root: Path | None = None,
) -> list[Exclusion]:
    """Apply the gate: prune non-publishable APKs from ``release_dir``.

    The decision is recomputed from the merged VirusTotal report every time
    this runs, so calling it from both the release-notes step and the
    create-release step is idempotent.  When the merged report is missing,
    every built pair is treated as unscanned and withheld (fail closed).

    When ``base_inputs_root`` is given, the gate also enumerates each
    pair's expected base files from the collected base-input
    manifests, so a base file that never produced a scan entry
    withholds its pair instead of being masked by a sibling's clean
    result (C5-03).
    """
    if pairs is None:
        pairs = _gate_pairs(artifact_root, report_root)
    payload = load_report(vt_report)
    if payload is None:
        exclusions = unknown_exclusions(pairs)
    elif _provenance_mismatch(payload, release_tag):
        # Audit D4: the base report now carries chunk provenance
        # (stamped by merge_virustotal_reports).  A report tied to a
        # different run or tag must not drive publish decisions.
        print(
            "::error::Base VirusTotal report provenance does not "
            "match this run/release; withholding every pair",
            flush=True,
        )
        exclusions = unknown_exclusions(pairs)
    else:
        expected = (
            expected_base_files(base_inputs_root)
            if base_inputs_root is not None
            else None
        )
        if (
            base_inputs_root is not None
            and base_inputs_root.is_dir()
            and not expected
            and pairs
        ):
            # Audit D7: the collected base-inputs root EXISTS but no
            # manifest could be enumerated from it — that is a broken
            # collect step, not "pairs have no expected files".  Fail
            # closed instead of silently degrading to
            # report-only matching.
            print(
                "::error::Base-input manifests were expected under "
                f"{base_inputs_root} but none could be read; "
                "withholding every pair",
                flush=True,
            )
            exclusions = unknown_exclusions(pairs)
        else:
            hashes = (
                expected_base_hashes(base_inputs_root)
                if base_inputs_root is not None
                else None
            )
            exclusions = compute_exclusions(
                payload, pairs, expected_files=expected, expected_hashes=hashes
            )
    result = apply_exclusions(
        exclusions,
        artifact_root=artifact_root,
        release_dir=release_dir,
        exclusions_path=exclusions_path,
        release_tag=release_tag,
    )
    withheld = {(item.app_name, item.source) for item in result}
    _sweep_unattributed(
        release_dir,
        {
            name
            for pair in pairs
            if pair not in withheld
            for name in release_apk_names(artifact_root, pair[0], pair[1])
        },
    )
    return result
