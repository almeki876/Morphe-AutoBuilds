"""Resolve Android versionCode values from AndroidAPKsFree history pages.

AndroidAPKsFree (androidapksfree.com) keeps a public old-version index per
app at ``/<app-slug>/<package-with-dashes>/old/``. Every release heading on
that index is printed as ``<App Name> <versionName> (<versionCode>)``, which
makes the page a machine-readable versionName -> versionCode table for apps
the package-addressed metadata providers (APKPure, Uptodown, APKMirror) do
not carry.

This module is an identity resolver only: it never downloads APK bytes.
It is registered in ``providers.IDENTITY_ONLY_MODULES``, not in the
download ``providers.MODULES``: the site exposes release headings
(identity) but no machine-readable exact-version download endpoint,
and as an untrusted mirror it is not promoted to a download route
(PDCA P-06 declaration withdrawal). Results that do not exactly match
a patch candidate are discarded by the caller.
"""

from __future__ import annotations

import logging
import re
from urllib.parse import urlencode, urljoin, urlparse

from bs4 import BeautifulSoup

from src import utils
from src.versioning import VersionCandidate, remember_version_code


SITE_BASE_URL = "https://androidapksfree.com"

# curl-cffi supplies a User-Agent matching its TLS browser impersonation;
# keep only the neutral headers, as on the APKPure website path.
HEADERS = {
    "Accept-Language": "en-US,en;q=0.9",
    "Referer": f"{SITE_BASE_URL}/",
}

TIMEOUT = 15

# Each index page lists roughly ten releases. Eight pages bound the lookup
# cost while still covering the long histories this site is useful for.
MAX_PAGES = 8

# Release headings look like "Telegram 12.9.2 (69919)" or
# "WhatsApp 2.18.29 (452151) (Stable)". The versionName is the last
# whitespace-delimited token before the numeric code group; trailing
# non-numeric groups such as "(Stable)" are annotations, not identity.
_HEADING_RE = re.compile(
    r"(?P<name>\S+)\s*\((?P<code>\d+)\)\s*(?:\([^()]*\)\s*)*$"
)


def _fetch_soup(url: str) -> BeautifulSoup | None:
    """Fetch one page as soup; ``None`` on any ordinary HTTP failure.

    ``utils.BotProtectionError`` deliberately propagates: once the host is
    circuit-broken, the orchestrator should move to another provider
    instead of probing this one once per candidate.
    """
    try:
        response = utils.cf_aware_get(
            url,
            headers=HEADERS,
            timeout=TIMEOUT,
            retries=2,
        )
    except utils.BotProtectionError:
        raise
    except Exception as error:
        logging.info("AndroidAPKsFree page failed at %s: %s", url, error)
        return None
    if response.status_code != 200:
        logging.info(
            "AndroidAPKsFree page status=%s at %s", response.status_code, url
        )
        return None
    return BeautifulSoup(response.content, "html.parser")


def _discover_index_urls(package: str) -> list[str]:
    """Find the app's old-version index URL via the site search.

    The index path is ``/<app-slug>/<package-with-dashes>/old/``; the slug
    segment is display text and cannot be derived from the package ID, so it
    is discovered from search-result links that carry the deterministic
    dashed-package segment. App-page links are normalized to their index.
    """
    dashed = package.replace(".", "-")
    soup = _fetch_soup(f"{SITE_BASE_URL}/?{urlencode({'s': dashed})}")
    if soup is None:
        return []

    urls: list[str] = []
    for anchor in soup.find_all("a", href=True):
        absolute = urljoin(SITE_BASE_URL, anchor["href"].split("#", 1)[0])
        path = urlparse(absolute).path
        if path.endswith(f"/{dashed}/old/"):
            index_url = f"{SITE_BASE_URL}{path}"
        elif path.endswith(f"/{dashed}/"):
            index_url = f"{SITE_BASE_URL}{path}old/"
        else:
            continue
        if index_url not in urls:
            urls.append(index_url)
    return urls


def _identities_from_soup(soup: BeautifulSoup) -> list[tuple[str, str]]:
    """Extract (versionName, versionCode) pairs from release headings."""
    identities: list[tuple[str, str]] = []
    for heading in soup.find_all("h3"):
        text = " ".join(heading.get_text(" ", strip=True).split())
        match = _HEADING_RE.search(text)
        if match:
            identities.append((match.group("name"), match.group("code")))
    return identities


def _history_identities(
    package: str,
    wanted: set[str],
) -> list[tuple[str, str]]:
    """Collect release identities from the app's paginated history index."""
    identities: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for base_url in _discover_index_urls(package):
        for page in range(1, MAX_PAGES + 1):
            url = base_url if page == 1 else f"{base_url}page/{page}/"
            soup = _fetch_soup(url)
            if soup is None:
                break
            rows = _identities_from_soup(soup)
            if not rows:
                break
            for identity in rows:
                if identity not in seen:
                    seen.add(identity)
                    identities.append(identity)
            if wanted and all(
                any(name == name_wanted for name, _ in identities)
                for name_wanted in wanted
            ):
                return identities
    return identities


def resolve_candidate_identities(
    package: str,
    candidates: list[VersionCandidate],
) -> list[VersionCandidate]:
    """Enrich exact patch versionNames with AndroidAPKsFree versionCodes."""
    if not package or not candidates:
        return list(candidates)

    pending = {
        index for index, candidate in enumerate(candidates) if not candidate.code
    }
    if not pending:
        return list(candidates)

    wanted = {candidates[index].name for index in pending}
    try:
        identities = _history_identities(package, wanted)
    except utils.BotProtectionError:
        # Fail fast, as on the APKMirror path: the host is circuit-broken
        # and the orchestrator should continue with another provider.
        raise
    except Exception as error:
        logging.info(
            "AndroidAPKsFree history identity lookup failed for %s: %s",
            package,
            error,
        )
        return list(candidates)

    resolved = list(candidates)
    for name, code in identities:
        for index in list(pending):
            requested = candidates[index]
            if not requested.matches(name, code):
                continue
            resolved[index] = VersionCandidate(
                name=name,
                code=code,
                raw=requested.raw,
            )
            remember_version_code(package, name, code)
            logging.info(
                "✓ AndroidAPKsFree resolved patch-required Android identity "
                "%s -> %s",
                requested.describe(),
                resolved[index].describe(),
            )
            pending.remove(index)
        if not pending:
            break
    return resolved
