"""F-Droid index identity resolver.

F-Droid publishes a machine-readable index (``index-v2.json``) for both its
main repository and its Archive repository. Every build entry carries the
exact Android ``versionName``/``versionCode`` pair from the APK manifest, so
for FOSS apps this is the most authoritative public name -> code mapping
available: no HTML scraping and no third-party mirror is involved.

This module only resolves release identities. APK bytes keep coming from the
existing routes (apkeep's fdroid source for the main repository and
``downloader.download_from_fdroid_archive`` for the Archive).

Registration: expose this module in ``providers.MODULES`` under the key
``"fdroid"`` (and optionally in ``providers.IDENTITY_RESOLUTION_PRIORITY``);
``providers.identity_resolution_order()`` picks up any module that defines
``resolve_candidate_identities`` automatically.
"""

from __future__ import annotations

import logging

from src import utils
from src.versioning import VersionCandidate, remember_version_code

MAIN_INDEX_URL = "https://f-droid.org/repo/index-v2.json"
ARCHIVE_INDEX_URL = "https://f-droid.org/archive/index-v2.json"

# The index documents are large (tens of MB of JSON), so allow a longer
# transfer than the small per-app metadata calls in other resolvers.
TIMEOUT = 60


# Process-level index cache, failures included. Identity resolution
# runs once per candidate set, and a job may resolve several times
# (provider chain, Japan-exit retry in a fresh process aside): without
# caching, a package absent from F-Droid re-downloaded both indexes
# (tens of MB, 60s timeout each) on every pass and burned the download
# budget before the Japan-exit retry could run (threads/disney-plus,
# 2026-12-11). One fetch per index per process is enough; the index
# does not change during a job.
_INDEX_CACHE: dict[str, dict | None] = {}


def _fetch_index(url: str) -> dict | None:
    """Return one parsed F-Droid index document, or ``None`` on failure.

    ``utils.cf_aware_get`` returns a plain response object without the
    context-manager protocol, so it must be used without ``with`` (the
    Archive download path in ``downloader`` documents the same pitfall).
    """
    if url in _INDEX_CACHE:
        return _INDEX_CACHE[url]
    try:
        result = _fetch_index_uncached(url)
    except Exception as error:
        # Cache the failure too: a timed-out index fetch must not be
        # retried (another 60s) on every resolution pass in this job.
        logging.info("F-Droid index fetch failed for %s: %s", url, error)
        result = None
    _INDEX_CACHE[url] = result
    return result


def _fetch_index_uncached(url: str) -> dict | None:
    response = utils.cf_aware_get(url, timeout=TIMEOUT, retries=2)
    if response.status_code != 200:
        logging.info(
            "F-Droid index metadata status=%s url=%s",
            response.status_code,
            url,
        )
        return None
    try:
        payload = response.json()
    except Exception as error:
        logging.info("F-Droid index metadata parse failed for %s: %s", url, error)
        return None
    return payload if isinstance(payload, dict) else None


def _index_identities(index: dict, package: str) -> list[VersionCandidate]:
    """Extract exact manifest identities for one package from an index.

    In index-v2, ``packages[pkg]["versions"]`` maps versionCode strings to
    build entries whose ``manifest`` repeats both identity fields. Duplicate
    builds of one release (for example per-ABI entries) collapse into a
    single identity.
    """
    packages = index.get("packages")
    if not isinstance(packages, dict):
        return []
    package_entry = packages.get(package)
    if not isinstance(package_entry, dict):
        return []

    versions = package_entry.get("versions")
    if isinstance(versions, dict):
        entries = list(versions.values())
    elif isinstance(versions, list):
        entries = versions
    else:
        return []

    identities: list[VersionCandidate] = []
    seen: set[tuple[str, str]] = set()
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        manifest = entry.get("manifest")
        if not isinstance(manifest, dict):
            continue
        name = str(manifest.get("versionName") or "").strip()
        raw_code = manifest.get("versionCode")
        code = str(raw_code).strip() if raw_code is not None else ""
        if not name or not code.isdigit():
            continue
        if (name, code) in seen:
            continue
        seen.add((name, code))
        try:
            identities.append(VersionCandidate(name=name, code=code))
        except ValueError:
            continue
    return identities


def _repo_identities(url: str, package: str) -> list[VersionCandidate]:
    index = _fetch_index(url)
    if index is None:
        return []
    return _index_identities(index, package)


def resolve_candidate_identities(
    package: str,
    candidates: list[VersionCandidate],
) -> list[VersionCandidate]:
    """Enrich exact patch versionNames with F-Droid Android versionCodes.

    The main repository index is consulted first; the Archive index is
    fetched only when some candidates are still unresolved, because rotated
    (older) releases live exclusively in the Archive. The patch candidate
    remains authoritative: an index row is accepted only when
    ``VersionCandidate.matches`` proves it is the same release, so a nearby
    release can never be substituted.
    """
    if not candidates:
        return []

    resolved = list(candidates)
    pending = set(range(len(candidates)))
    for url in (MAIN_INDEX_URL, ARCHIVE_INDEX_URL):
        if not pending:
            break
        try:
            identities = _repo_identities(url, package)
        except Exception as error:
            logging.info(
                "F-Droid identity lookup failed for %s via %s: %s",
                package,
                url,
                error,
            )
            continue
        for identity in identities:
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
                    "✓ F-Droid resolved patch-required Android identity %s -> %s",
                    requested.describe(),
                    resolved[index].describe(),
                )
                pending.remove(index)
            if not pending:
                break
    return resolved
