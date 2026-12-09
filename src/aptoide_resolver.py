"""Aptoide identity resolver.

Aptoide's public API (``listAppVersions``) is package-addressed and returns
both ``vername`` and the Android ``vercode`` for every hosted build, including
historical releases. That makes it a useful versionCode source for apps that
other indexes do not carry at all: no slug or hand-written config is needed,
only the package ID.

This module is the resolver half only. The download provider remains
``src.aptoide``; registration in ``src.providers`` is handled centrally so
this file can land independently.

Relationship to ``src.aptoide._find_version``: the page walk below follows
that function's design (same endpoint, page size, bounds, and vercode
extraction) and reuses ``BASE_URL``/``_normalize_vername`` directly. It
cannot call ``_find_version`` itself: as of 2026-12-08 the live API answers
with a top-level ``list``, while ``_find_version`` only reads
``datalist.list`` and therefore returns ``(None, None)`` even for hosted
versions (verified live against ``com.whatsapp``). The walk here parses
both shapes and collects every identity in one pass instead of rescanning
per version.
"""

from __future__ import annotations

import logging

from src import aptoide as _api
from src import utils
from src.versioning import VersionCandidate, remember_version_code


_PAGE_LIMIT = 100
_MAX_PAGES = 20


def _page_items(payload: object) -> tuple[list, object]:
    """Return (items, next_offset) from either Aptoide response shape.

    The live API currently answers with a top-level ``list``; older clients
    (and the existing download provider) were written against
    ``datalist.list``/``datalist.next``. Accept both so a server-side shape
    change cannot silently zero out resolution.
    """
    if not isinstance(payload, dict):
        return [], None
    items = payload.get("list")
    if isinstance(items, list):
        return items, None
    datalist = payload.get("datalist")
    if isinstance(datalist, dict):
        items = datalist.get("list")
        return (items if isinstance(items, list) else []), datalist.get("next")
    return [], None


def _identity_from_item(
    item: object, package: str
) -> tuple[VersionCandidate, bool] | None:
    """Return (identity, trusted) for one history row.

    Aptoide aggregates uploads from many user stores, so the same versionName
    can appear under several stores with different builds. ``trusted`` marks
    rows Aptoide itself ranks ``TRUSTED``; callers prefer those when more
    than one build claims the requested versionName.
    """
    if not isinstance(item, dict):
        return None
    item_package = item.get("package") or item.get("package_name")
    if item_package and str(item_package) != package:
        return None
    file_data = item.get("file")
    if not isinstance(file_data, dict):
        return None
    code = str(file_data.get("vercode", "")).strip()
    name = _api._normalize_vername(str(file_data.get("vername", ""))).strip()
    if not name or not code.isdigit():
        return None
    malware = file_data.get("malware")
    rank = malware.get("rank") if isinstance(malware, dict) else None
    trusted = str(rank or "").strip().upper() == "TRUSTED"
    return VersionCandidate(name=name, code=code), trusted


def _scan_history(
    package: str, extra: str
) -> list[tuple[VersionCandidate, bool]]:
    """Collect every (identity, trusted) pair from one listAppVersions walk."""
    identities: list[tuple[VersionCandidate, bool]] = []
    seen: dict[tuple[str, str], int] = {}
    offset = 0
    seen_offsets: set[int] = set()

    for _ in range(_MAX_PAGES):
        if offset in seen_offsets:
            break
        seen_offsets.add(offset)
        url = (
            f"{_api.BASE_URL}listAppVersions?package_name={package}"
            f"&limit={_PAGE_LIMIT}&offset={offset}{extra}"
        )
        response = utils.cf_aware_get(url)
        response.raise_for_status()
        items, raw_next = _page_items(response.json())
        if not items:
            break
        for item in items:
            parsed = _identity_from_item(item, package)
            if parsed is None:
                continue
            identity, trusted = parsed
            key = (identity.name, identity.code or "")
            if key in seen:
                # Same build listed by several stores: keep the stronger
                # trust signal.
                index = seen[key]
                if trusted and not identities[index][1]:
                    identities[index] = (identity, True)
                continue
            seen[key] = len(identities)
            identities.append((identity, trusted))
        try:
            next_offset = int(raw_next)
        except (TypeError, ValueError):
            next_offset = offset + len(items)
        if next_offset <= offset or len(items) < _PAGE_LIMIT:
            break
        offset = next_offset

    return identities


def _apply(
    package: str,
    candidates: list[VersionCandidate],
    resolved: list[VersionCandidate],
    pending: set[int],
    identities: list[tuple[VersionCandidate, bool]],
) -> None:
    """Match one identity listing against the still-unresolved candidates.

    TRUSTED rows are applied first so that, when several stores list
    different builds under one versionName, the code recorded for the patch
    candidate comes from Aptoide's trusted upload rather than whichever row
    happened to be listed first. The post-download manifest validation
    remains the final authority either way.
    """
    ordered = sorted(identities, key=lambda entry: not entry[1])
    for identity, _trusted in ordered:
        for index in list(pending):
            requested = candidates[index]
            if not requested.matches(identity.name, identity.code):
                continue
            resolved[index] = VersionCandidate(
                name=identity.name,
                code=identity.code,
                raw=requested.raw,
            )
            remember_version_code(package, identity.name, identity.code or "")
            logging.info(
                "✓ Aptoide resolved patch-required Android identity %s -> %s",
                requested.describe(),
                resolved[index].describe(),
            )
            pending.remove(index)
        if not pending:
            break


def resolve_candidate_identities(
    package: str,
    candidates: list[VersionCandidate],
) -> list[VersionCandidate]:
    """Enrich exact patch versionNames with Aptoide Android versionCodes."""
    if not package or not candidates:
        return list(candidates)

    resolved = list(candidates)
    pending = set(range(len(candidates)))
    try:
        _apply(
            package,
            candidates,
            resolved,
            pending,
            _scan_history(package, ""),
        )
        if pending:
            # The default listing and the ``aab=1`` listing expose different
            # build sets (split/AAB uploads appear only in the latter). One
            # extra bounded walk is cheap compared with a failed Play
            # resolution, so widen the scan only for what is still missing.
            _apply(
                package,
                candidates,
                resolved,
                pending,
                _scan_history(package, "&aab=1"),
            )
    except utils.BotProtectionError:
        # Fail fast like the other resolvers: the circuit breaker has marked
        # this host, and the orchestrator should move on, not probe further.
        raise
    except Exception as error:
        logging.info(
            "Aptoide history identity lookup failed for %s: %s", package, error
        )
        return list(candidates)
    return resolved
