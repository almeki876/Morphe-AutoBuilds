"""F-Droid index identity resolver and download provider.

F-Droid publishes a machine-readable index (``index-v2.json``) for both its
main repository and its Archive repository. Every build entry carries the
exact Android ``versionName``/``versionCode`` pair from the APK manifest, so
for FOSS apps this is the most authoritative public name -> code mapping
available: no HTML scraping and no third-party mirror is involved.

Besides identity resolution this module is a real download provider in
the main chain (PDCA P-06, さき 2026-12-15): the same index entries carry
the exact APK file name, so an exact patch version can be fetched from
the main repository, or from the Archive once it rotates out, without
scraping. F-Droid rebuilds are signed with the F-Droid key, not the
developer key; signer handling is provider-aware in
``providers.signing_cert_sha256`` and the per-provider signer
observation registry, so a developer pin never rejects an F-Droid build.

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
MAIN_BASE_URL = "https://f-droid.org/repo"
ARCHIVE_BASE_URL = "https://f-droid.org/archive"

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


# ---------------------------------------------------------------------------
# Download provider (main chain)
#
# The index entry for one build carries the exact APK file name
# (``file.name``), its SHA-256 and the manifest identity, so the main
# chain can fetch an exact patch version from F-Droid by package ID
# alone -- including apps published only on F-Droid. The main
# repository is tried first; a version that rotated out is served by
# the Archive index under the same file name. A nearby release is
# never substituted: the requested candidate must match the index
# identity exactly, mirroring identity resolution above.


def _index_builds(index: dict, package: str) -> list[dict]:
    """Extract downloadable builds for one package from an index.

    Each build is ``{name, code, file_name, nativecode, signer}``.
    Entries without a manifest identity or an APK file name are not
    downloadable and are skipped. ``nativecode`` is the manifest ABI
    list (empty for universal builds); ``signer`` is the index's
    signer certificate SHA-256 list when published (F-Droid rebuilds
    carry the F-Droid key, reproducible builds the developer key).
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

    builds: list[dict] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        manifest = entry.get("manifest")
        file_info = entry.get("file")
        if not isinstance(manifest, dict) or not isinstance(file_info, dict):
            continue
        name = str(manifest.get("versionName") or "").strip()
        raw_code = manifest.get("versionCode")
        code = str(raw_code).strip() if raw_code is not None else ""
        file_name = str(file_info.get("name") or "").strip().lstrip("/")
        if not name or not code.isdigit() or not file_name.endswith(".apk"):
            continue
        nativecode = manifest.get("nativecode")
        signer = entry.get("signer")
        signer_hashes: tuple[str, ...] = ()
        if isinstance(signer, dict) and isinstance(signer.get("sha256"), list):
            signer_hashes = tuple(
                str(value).strip().lower()
                for value in signer["sha256"]
                if isinstance(value, str) and value.strip()
            )
        builds.append(
            {
                "name": name,
                "code": code,
                "file_name": file_name,
                "nativecode": tuple(nativecode)
                if isinstance(nativecode, list)
                else (),
                "signer": signer_hashes,
                "sha256": str(file_info.get("sha256") or "").strip().lower(),
            }
        )
    return builds


def _repo_builds(url: str, package: str) -> list[dict]:
    index = _fetch_index(url)
    if index is None:
        return []
    return _index_builds(index, package)


def _pick_build(
    builds: list[dict], required_arch: str | None
) -> dict | None:
    """Pick the best build among exact-identity matches.

    Highest versionCode wins. When an arch is required, a build whose
    nativecode serves it (or a universal build) is preferred, and a
    build that provably cannot serve it is never returned -- the
    chain moves on instead of downloading a wrong-ABI APK. The
    downstream ABI gate remains the final check on the real bytes.
    """
    if not builds:
        return None
    ordered = sorted(builds, key=lambda build: int(build["code"]), reverse=True)
    if not required_arch:
        return ordered[0]
    for build in ordered:
        if not build["nativecode"] or required_arch in build["nativecode"]:
            return build
    return None


def _download_url_for(
    package: str,
    matches,
    required_arch: str | None,
) -> str | None:
    """Resolve one exact build to its APK URL, main repo then Archive."""
    for index_url, base_url in (
        (MAIN_INDEX_URL, MAIN_BASE_URL),
        (ARCHIVE_INDEX_URL, ARCHIVE_BASE_URL),
    ):
        builds = [build for build in _repo_builds(index_url, package) if matches(build)]
        build = _pick_build(builds, required_arch)
        if build is None:
            continue
        remember_version_code(package, build["name"], build["code"])
        logging.info(
            "✓ F-Droid exact build %s %s (%s) signer=%s",
            package,
            build["name"],
            build["code"],
            ",".join(build["signer"]) or "unpublished",
        )
        return f"{base_url}/{build['file_name']}"
    return None


def get_latest_version(app_name: str, config: dict) -> str | None:
    """Return the newest versionName F-Droid publishes for the package."""
    package = str(config.get("package") or "").strip()
    if not package:
        return None
    for index_url in (MAIN_INDEX_URL, ARCHIVE_INDEX_URL):
        builds = _repo_builds(index_url, package)
        if builds:
            latest = max(builds, key=lambda build: int(build["code"]))
            remember_version_code(package, latest["name"], latest["code"])
            return latest["name"]
    return None


def get_download_link(version: str, app_name: str, config: dict) -> str | None:
    """Return the exact-version APK URL, or raise when not published.

    Raising (instead of returning ``None``) keeps "F-Droid does not
    carry this release" visible as this provider's failure reason in
    the chain, matching the other exact-version providers.
    """
    package = str(config.get("package") or "").strip()
    if not package:
        raise ValueError(f"fdroid: no package configured for {app_name}")
    wanted = str(version).strip()
    url = _download_url_for(
        package,
        lambda build: build["name"] == wanted,
        config.get("arch") or None,
    )
    if url is None:
        raise ValueError(
            f"fdroid: version '{version}' not found for {app_name} ({package})"
        )
    return url


def get_download_link_for_candidate(
    candidate: VersionCandidate,
    app_name: str,
    config: dict,
    required_arch: str | None = None,
) -> str | None:
    """Return the APK URL for one exact patch candidate.

    The candidate identity (name and, when known, versionCode) must
    match the index entry exactly; a same-name sibling build with a
    different code is a different distribution build and is only
    accepted when the candidate itself carries no code claim.
    """
    package = str(config.get("package") or "").strip()
    if not package:
        raise ValueError(f"fdroid: no package configured for {app_name}")
    url = _download_url_for(
        package,
        lambda build: candidate.matches(build["name"], build["code"]),
        required_arch or config.get("arch") or None,
    )
    if url is None:
        raise ValueError(
            f"fdroid: version '{candidate.describe()}' not found for "
            f"{app_name} ({package})"
        )
    return url
