"""Exact Uptodown history lookup layered on the existing hardened provider.

Uptodown's eAPI exposes Android versionName and versionCode as separate fields.
Patch compatibility is the release-selection source of truth; this module can
therefore enrich a patch-compatible versionName or versionCode with the other
half of the Android release identity before Google Play or mirror downloads are
attempted. Download resolution keeps the same exact matching, bounded history
pagination, hardened HTTP handling, and public-page fallback.

Identity resolution is deliberately redundant, because each single route has
failed in production before: the eAPI history is tried first, then the public
website's own version-history JSON (which does not depend on the eAPI), then
SHA-256 based VirusTotal manifest lookups driven first by the eAPI rows
themselves, then by the current download page, and finally by each release's
own historical download page. A row whose version string is a composite
``name.code`` label (e.g. Windscribe's ``4.3.2360``) and carries no explicit
versionCode field can still contribute its code, under strict guards, because
the code embedded in the label is the file's real manifest versionCode.
"""

from __future__ import annotations

import logging
import json
import os
import re
from collections.abc import Iterator
from pathlib import Path
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup

from src import uptodown as legacy
from src import uptodown_machine as fallback
from src import utils
from src.versioning import VersionCandidate, parse_candidate, remember_version_code
from src.virustotal_keys import api_keys_from_env


_API_PAGE_LIMIT = 50
_API_MAX_PAGES = 20
_WEB_HISTORY_MAX_PAGES = 10
_ENTRY_HASH_VT_BUDGET = 4
_OFFICIAL_DOWNLOAD_HOST_SUFFIXES = ("uptodown.com", "uptodown.net")
_CONFIG_DIR = Path("apps/uptodown")
_SHA256_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")
_NAME_KEYS = ("version", "versionName", "version_name")
_CODE_KEYS = ("versionCode", "versioncode", "version_code")
# Some vendors publish one composite label whose trailing component is the
# manifest versionCode itself (Windscribe ``4.3.2360``, Gboard
# ``18.8.3.1022711984``). Only derive a code when the label is a short dotted
# name (at most three components) followed by a component of at least four
# digits, so ordinary four-component versionNames such as ``32.13.2.100``
# (trailing component ``100``) are never split.
_COMPOSITE_CODE_RE = re.compile(r"^(?P<name>\d+(?:\.\d+){0,2})\.(?P<code>\d{4,})$")


def _derive_composite_code(name: str) -> str | None:
    """Return the versionCode embedded in a composite ``name.code`` label."""
    match = _COMPOSITE_CODE_RE.match(name)
    return match.group("code") if match else None


def _entry_identity(entry: dict) -> VersionCandidate | None:
    """Return the Android release identity represented by one history row."""
    name = ""
    for key in _NAME_KEYS:
        name = str(entry.get(key) or "").strip()
        if name:
            break
    raw_code = None
    for key in _CODE_KEYS:
        if entry.get(key) is not None:
            raw_code = entry.get(key)
            break
    code = str(raw_code).strip() if raw_code is not None else None
    if not code:
        code = _derive_composite_code(name)
    if not name:
        return None
    try:
        return VersionCandidate(name=name, code=code)
    except ValueError:
        return None


def _entry_sha256(entry: dict) -> str | None:
    """Return the file SHA-256 a history row carries about its own file."""
    for key in ("sha256", "sha-256", "SHA256"):
        match = _SHA256_RE.search(str(entry.get(key) or ""))
        if match:
            return match.group(0).casefold()
    return None


def _entry_matches_candidate(entry: dict, candidate: VersionCandidate) -> bool:
    """Compare separate eAPI versionName/versionCode fields exactly."""
    identity = _entry_identity(entry)
    return bool(identity and candidate.matches(identity.name, identity.code))


def _iter_api_version_entries(
    package: str,
    *,
    app_id: int | str | None = None,
) -> Iterator[dict]:
    """Yield bounded eAPI history rows for one exact Android package."""
    if not package:
        return

    resolved_app_id = app_id or legacy._api_app_id(package)
    if not resolved_app_id:
        return

    offset = 0
    seen_offsets: set[int] = set()
    for page_index in range(_API_MAX_PAGES):
        if offset in seen_offsets:
            break
        seen_offsets.add(offset)

        response = legacy._api_get(
            f"/v3/app/{resolved_app_id}/device/1/compatible/versions"
            f"?page[limit]={_API_PAGE_LIMIT}&page[offset]={offset}"
        )
        logging.info(
            "Uptodown exact eAPI versions status=%s package=%s page=%d offset=%d",
            response.status_code,
            package,
            page_index + 1,
            offset,
        )
        if response.status_code != 200:
            return

        payload = response.json()
        versions = payload.get("data", []) if isinstance(payload, dict) else []
        if not isinstance(versions, list) or not versions:
            break

        for entry in versions:
            if isinstance(entry, dict):
                yield entry

        if len(versions) < _API_PAGE_LIMIT:
            break
        offset += len(versions)


def _apply_identity(
    package: str,
    identity: VersionCandidate,
    candidates: list[VersionCandidate],
    resolved: list[VersionCandidate],
    pending: set[int],
    index: int,
) -> None:
    requested = candidates[index]
    adds_code = bool(identity.code) and not requested.code
    adds_name = bool(identity.name) and not requested.name
    already_complete = bool(requested.code and requested.name)
    if not (adds_code or adds_name or already_complete):
        # A match that adds no information (e.g. the same name with no
        # versionCode) must not mark the candidate resolved: later routes
        # (VirusTotal manifest enrichment) may still supply the missing half.
        return
    resolved[index] = VersionCandidate(
        name=identity.name or requested.name,
        code=identity.code or requested.code,
        raw=requested.raw,
    )
    if identity.code:
        remember_version_code(package, identity.name, identity.code)
    logging.info(
        "✓ Resolved patch-required Android identity %s -> %s",
        requested.describe(),
        resolved[index].describe(),
    )
    pending.remove(index)


def _match_entry_stream(
    entries: Iterator[dict],
    package: str,
    candidates: list[VersionCandidate],
    resolved: list[VersionCandidate],
    pending: set[int],
) -> None:
    """Match history rows against pending candidates until all resolve.

    A row that names the right release but does not carry its versionCode can
    still prove the code: the row's own file SHA-256 is resolved through
    VirusTotal's manifest metadata, so the code comes from the actual file the
    row describes rather than from a neighbouring release.
    """
    hash_budget = _ENTRY_HASH_VT_BUDGET
    for entry in entries:
        identity = _entry_identity(entry)
        if identity is None:
            continue

        digest = _entry_sha256(entry) if identity.code is None else None
        for index in list(pending):
            requested = candidates[index]
            if requested.matches(identity.name, identity.code):
                best = identity
                if identity.code is None and digest and hash_budget > 0:
                    hash_budget -= 1
                    verified = _vt_identity_from_hash(package, requested, digest)
                    if verified is not None:
                        best = verified
                _apply_identity(package, best, candidates, resolved, pending, index)
            elif (
                identity.code is None
                and digest
                and hash_budget > 0
                and requested.name == identity.name
            ):
                # Strict (name + code) candidate: the name agrees but the row
                # cannot prove the code on its own. Let the file hash decide.
                hash_budget -= 1
                verified = _vt_identity_from_hash(package, requested, digest)
                if verified is not None and requested.matches(
                    verified.name, verified.code
                ):
                    _apply_identity(
                        package, verified, candidates, resolved, pending, index
                    )

        if not pending:
            break


def resolve_candidate_identities(
    package: str,
    candidates: list[VersionCandidate],
) -> list[VersionCandidate]:
    """Enrich patch-compatible releases with live versionName/versionCode pairs.

    The patch candidate remains authoritative: a provider row is accepted only
    when ``VersionCandidate.matches`` proves it is the same release. A name-only
    patch requirement may therefore learn its Android versionCode, while a
    code-only patch requirement may learn its real versionName. Nearby releases
    can never replace the patch-required release.
    """
    if not candidates:
        return []

    resolved = list(candidates)
    pending = set(range(len(candidates)))
    _match_entry_stream(
        _iter_api_version_entries(package),
        package,
        candidates,
        resolved,
        pending,
    )

    if pending:
        _resolve_web_history_identities(package, candidates, resolved, pending)
    if pending:
        _resolve_current_page_identities(package, candidates, resolved, pending)
    if pending:
        _resolve_historical_page_identities(
            package, candidates, resolved, pending
        )

    return resolved


def _web_app_code(slug: str) -> str | None:
    """Read the numeric app code the website embeds in its versions page."""
    url = f"https://{slug}.en.uptodown.com/android/versions"
    response = utils.cf_aware_get(url, timeout=30, retries=2)
    if response.status_code != 200:
        return None
    soup = BeautifulSoup(response.content, "html.parser")
    heading = soup.find("h1", id="detail-app-name")
    code = heading.get("data-code") if heading else None
    return str(code) if code else None


def _iter_web_version_entries(slug: str, app_code: str) -> Iterator[dict]:
    """Yield bounded rows from the website's own version-history JSON."""
    base = f"https://{slug}.en.uptodown.com/android"
    for page in range(1, _WEB_HISTORY_MAX_PAGES + 1):
        response = utils.cf_aware_get(
            f"{base}/apps/{app_code}/versions/{page}",
            timeout=30,
            retries=2,
        )
        if response.status_code != 200:
            return
        try:
            payload = response.json()
        except Exception:
            return
        entries = payload.get("data", []) if isinstance(payload, dict) else []
        if not isinstance(entries, list) or not entries:
            return
        for entry in entries:
            if isinstance(entry, dict):
                yield entry


def _resolve_web_history_identities(
    package: str,
    candidates: list[VersionCandidate],
    resolved: list[VersionCandidate],
    pending: set[int],
) -> None:
    """Enrich releases from the public version-history JSON.

    This route shares no infrastructure with the eAPI, so it still works when
    the API is down or its app-id lookup fails, as long as a slug is
    configured for the package.
    """
    for slug in _configured_slugs(package):
        try:
            app_code = _web_app_code(slug)
            if not app_code:
                continue
            _match_entry_stream(
                _iter_web_version_entries(slug, app_code),
                package,
                candidates,
                resolved,
                pending,
            )
        except Exception as error:
            logging.info(
                "Uptodown web history identity lookup failed for %s: %s",
                package,
                utils.safe_text_for_log(error),
            )
        if not pending:
            break


def _configured_slugs(package: str) -> list[str]:
    """Return exact configured Uptodown slugs for one package."""
    slugs: list[str] = []
    if not _CONFIG_DIR.is_dir():
        return slugs
    for path in sorted(_CONFIG_DIR.glob("*.json")):
        try:
            config = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(config, dict) or str(config.get("package") or "") != package:
            continue
        slug = str(config.get("name") or "").strip()
        if slug and slug not in slugs:
            slugs.append(slug)
    return slugs


def _row_value(soup: BeautifulSoup, label: str) -> str | None:
    wanted = label.casefold()
    for row in soup.select("tr"):
        cells = row.find_all(["th", "td"])
        if len(cells) < 2:
            continue
        if cells[-2].get_text(" ", strip=True).casefold() != wanted:
            continue
        value = cells[-1].get_text(" ", strip=True)
        if value:
            return value
    return None


def _extract_page_hash(
    content: bytes,
    package: str,
    candidate: VersionCandidate,
) -> str | None:
    """Read a release SHA-256 from one download page's public HTML.

    The page is accepted only when its own technical table names the exact
    package and its primary metadata (title / version header / social title)
    names the exact release, so a hash can never be borrowed from another app
    or another version.
    """
    soup = BeautifulSoup(content, "html.parser")
    if _row_value(soup, "Package Name") != package:
        return None

    primary: list[str] = []
    if soup.title and soup.title.string:
        primary.append(soup.title.string.strip())
    current = soup.select_one("div.version")
    if current:
        primary.append(current.get_text(" ", strip=True))
    for attrs in ({"property": "og:title"}, {"name": "twitter:title"}):
        meta = soup.find("meta", attrs=attrs)
        if meta and meta.get("content"):
            primary.append(str(meta["content"]).strip())
    if not any(
        re.search(
            rf"(?<![0-9A-Za-z]){re.escape(alias)}(?![0-9A-Za-z])",
            text,
            flags=re.IGNORECASE,
        )
        for alias in candidate.aliases("uptodown")
        for text in primary
    ):
        return None

    digest_text = _row_value(soup, "SHA256") or ""
    match = _SHA256_RE.search(digest_text)
    return match.group(0).casefold() if match else None


def _current_page_hash(
    package: str,
    candidate: VersionCandidate,
    slug: str,
) -> str | None:
    """Read an exact current release SHA-256 from public Uptodown HTML."""
    url = f"https://{slug}.en.uptodown.com/android/download"
    response = utils.cf_aware_get(url, timeout=30, retries=2)
    logging.info(
        "Uptodown exact current metadata status=%s package=%s",
        response.status_code,
        package,
    )
    if response.status_code != 200:
        return None
    return _extract_page_hash(response.content, package, candidate)


def _historical_page_hash(
    package: str,
    candidate: VersionCandidate,
    slug: str,
) -> str | None:
    """Read an older release's SHA-256 from its own Uptodown download page.

    The versions list links every release card to that release's download
    page; the card is located with the same exact alias matching the legacy
    download path uses, and the target page must then prove package and
    version again through its technical table before its hash is trusted.
    """
    versions_url = f"https://{slug}.en.uptodown.com/android/versions"
    response = utils.cf_aware_get(versions_url, timeout=30, retries=2)
    if response.status_code != 200:
        return None
    soup = BeautifulSoup(response.content, "html.parser")

    aliases = set(candidate.aliases("uptodown"))
    for version_node in soup.select("#versions-items-list .version"):
        text = version_node.get_text(" ", strip=True)
        parsed = parse_candidate(text)
        names = {text}
        if parsed is not None:
            names.add(parsed.name)
            if parsed.code:
                names.add(parsed.code)
        if not aliases.intersection(names):
            continue

        containers = [version_node]
        containers.extend(list(version_node.parents)[:4])
        for container in containers:
            getter = getattr(container, "get", None)
            if getter is None:
                continue
            for value in (getter("data-url"), getter("href")):
                if not value:
                    continue
                value = str(value).strip()
                if "download" not in value:
                    continue
                page_url = urljoin(versions_url, value)
                try:
                    page = utils.cf_aware_get(page_url, timeout=30, retries=2)
                except Exception as error:
                    logging.info(
                        "Uptodown historical page %s failed: %s",
                        page_url,
                        utils.safe_text_for_log(error),
                    )
                    continue
                if page.status_code != 200:
                    continue
                digest = _extract_page_hash(page.content, package, candidate)
                if digest:
                    return digest
    return None


def _vt_identity_from_hash(
    package: str,
    requested: VersionCandidate,
    digest: str,
) -> VersionCandidate | None:
    """Resolve one file hash to the manifest identity VT recorded for it."""
    from src import virustotal_identity

    try:
        identities = virustotal_identity.identities_for_sha256(digest, package)
    except Exception as error:
        logging.info(
            "Uptodown/VirusTotal identity lookup failed for %s %s: %s",
            package,
            requested.describe(),
            type(error).__name__,
        )
        return None
    return next(
        (
            item
            for item in identities
            if item.code and requested.matches(item.name, item.code)
        ),
        None,
    )


def _resolve_current_page_identities(
    package: str,
    candidates: list[VersionCandidate],
    resolved: list[VersionCandidate],
    pending: set[int],
) -> None:
    """Enrich current releases via provider SHA-256 and VT manifest metadata."""
    if not api_keys_from_env():
        return

    for slug in _configured_slugs(package):
        for index in list(pending):
            requested = candidates[index]
            try:
                digest = _current_page_hash(package, requested, slug)
                if not digest:
                    continue
                identity = _vt_identity_from_hash(package, requested, digest)
            except Exception as error:
                logging.info(
                    "Uptodown/VirusTotal identity lookup failed for %s %s: %s",
                    package,
                    requested.describe(),
                    type(error).__name__,
                )
                continue
            if identity is None:
                continue
            _apply_identity(package, identity, candidates, resolved, pending, index)
        if not pending:
            break


def _resolve_historical_page_identities(
    package: str,
    candidates: list[VersionCandidate],
    resolved: list[VersionCandidate],
    pending: set[int],
) -> None:
    """Enrich older releases via their own download pages' SHA-256 and VT.

    The current-page route can only ever vouch for the release Uptodown
    currently serves. Patch targets are usually older, so each pending
    candidate is also looked up on its own historical download page.
    """
    if not api_keys_from_env():
        return

    for slug in _configured_slugs(package):
        for index in list(pending):
            requested = candidates[index]
            try:
                digest = _historical_page_hash(package, requested, slug)
                if not digest:
                    continue
                identity = _vt_identity_from_hash(package, requested, digest)
            except Exception as error:
                logging.info(
                    "Uptodown/VirusTotal historical lookup failed for %s %s: %s",
                    package,
                    requested.describe(),
                    type(error).__name__,
                )
                continue
            if identity is None:
                continue
            _apply_identity(package, identity, candidates, resolved, pending, index)
        if not pending:
            break


def _safe_download_url(value: object) -> str | None:
    """Accept only HTTPS download URLs on Uptodown-owned domains."""
    url = str(value or "").strip()
    if not url:
        return None
    parsed = urlparse(url)
    host = (parsed.hostname or "").casefold().rstrip(".")
    if parsed.scheme != "https":
        return None
    if not any(
        host == suffix or host.endswith(f".{suffix}")
        for suffix in _OFFICIAL_DOWNLOAD_HOST_SUFFIXES
    ):
        return None
    return url


def _exact_api_download_link(
    package: str,
    candidate: VersionCandidate,
) -> str | None:
    """Resolve an exact release from bounded, paginated Uptodown eAPI history."""
    if not package:
        return None

    app_id = legacy._api_app_id(package)
    if not app_id:
        return None
    target = next(
        (
            entry
            for entry in _iter_api_version_entries(package, app_id=app_id)
            if _entry_matches_candidate(entry, candidate)
        ),
        None,
    )
    if target is None:
        return None

    file_id = target.get("fileID") or target.get("fileid")
    if not file_id:
        return None
    download_response = legacy._api_get(
        f"/apps/{app_id}/file/{file_id}/downloadUrl?update=0"
    )
    logging.info(
        "Uptodown exact eAPI download URL status=%s package=%s",
        download_response.status_code,
        package,
    )
    if download_response.status_code != 200:
        return None
    download_payload = download_response.json()
    # Same success contract as the legacy caller: an explicit failure
    # report invalidates any downloadURL present in the payload.
    if (
        isinstance(download_payload, dict)
        and "success" in download_payload
        and download_payload.get("success") != 1
    ):
        logging.info(
            "Uptodown exact eAPI download URL reported success=%s package=%s",
            download_payload.get("success"),
            package,
        )
        return None
    data = (
        download_payload.get("data", {})
        if isinstance(download_payload, dict)
        else {}
    )
    link = (
        _safe_download_url(data.get("downloadURL"))
        if isinstance(data, dict)
        else None
    )
    if link:
        logging.info(
            "✓ Uptodown exact eAPI resolved %s %s",
            package,
            candidate.describe(),
        )
    return link


def _try_exact_api(
    candidate: VersionCandidate,
    app_name: str,
    config: dict,
) -> str | None:
    package = str(config.get("package") or "").strip()
    try:
        return _exact_api_download_link(package, candidate)
    except Exception as error:
        logging.info(
            "Uptodown exact eAPI failed for %s %s; using public fallback: %s",
            app_name,
            candidate.describe(),
            utils.safe_text_for_log(error),
        )
        return None


def get_latest_version(app_name: str, config: dict) -> str | None:
    return fallback.get_latest_version(app_name, config)


def get_download_link(
    version: str,
    app_name: str,
    config: dict,
    *,
    candidate: VersionCandidate | None = None,
) -> str | None:
    requested = candidate or VersionCandidate(name=version)
    link = _try_exact_api(requested, app_name, config)
    if link:
        return link
    return fallback.get_download_link(
        version,
        app_name,
        config,
        candidate=requested,
    )


def get_download_link_for_candidate(
    candidate: VersionCandidate,
    app_name: str,
    config: dict,
) -> str | None:
    link = _try_exact_api(candidate, app_name, config)
    if link:
        return link
    return fallback.get_download_link_for_candidate(candidate, app_name, config)


def generate_possible_uptodown_names(config: dict) -> list:
    return fallback.generate_possible_uptodown_names(config)


def __getattr__(name: str):
    return getattr(fallback, name)
