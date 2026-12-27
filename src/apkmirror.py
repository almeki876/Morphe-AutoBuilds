"""APKMirror provider.

Release URLs are discovered from APKMirror's own app/search pages instead of
being guessed from titles. This survives publisher/app renames and avoids the
large bursts of predictable 404 requests that trigger anti-bot protection.
"""

from __future__ import annotations

import json
import logging
import os
import random
import re
import threading
import time
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urljoin, urlparse

from bs4 import BeautifulSoup

from src import utils
from src.downloads import DownloadSpec
from src.versioning import VersionCandidate, remember_version_code


BASE_URL = "https://www.apkmirror.com"
HEADERS = {
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Referer": f"{BASE_URL}/",
}
_RELEASE_HREF_RE = re.compile(r"^/apk/[^/]+/[^/]+/[^/]+-release/?$")
_DISCOVERY_PAGES: dict[str, BeautifulSoup | None] = {}
_DISCOVERY_FINAL_URLS: dict[str, str] = {}
_RELEASE_PAGES: dict[str, tuple[BeautifulSoup, str, str]] = {}
_DISCOVERY_BLOCKED = False
_LAST_REQUEST_AT = 0.0
# URLs whose browser rendering hit an interactive challenge in this
# process, mapped to the monotonic time of the failure. Bot protection
# challenges are retried across several call sites (release probes,
# discovery, per-candidate loops) and parallel metadata probes; without
# this negative cache each call would spawn a fresh browser for the
# same challenged page. Only challenge failures are cached, and only
# for a bounded TTL: the previous permanent, all-failure cache could
# never self-heal (a cached URL never reached the renderer again, so
# the success path that cleared it was unreachable), and one transient
# driver error poisoned the URL for the whole process.
_BROWSER_FAILED_URLS: dict[str, float] = {}
_BROWSER_FAILURE_TTL_SECONDS = 900.0
# Serializes real-browser fallbacks: metadata probes may run on parallel
# threads, and a burst of simultaneous browser launches is both heavy
# and counterproductive against bot protection.
_BROWSER_RENDER_LOCK = threading.Lock()
_THROTTLE_LOCK = threading.Lock()


def _throttle() -> None:
    """Space page requests so parallel Actions jobs do not trigger 429 bursts."""
    global _LAST_REQUEST_AT
    try:
        interval = max(
            0.0,
            float(os.getenv("APKMIRROR_REQUEST_INTERVAL_SECONDS", "3.5")),
        )
    except ValueError:
        interval = 3.5
    # Reserve the next slot atomically, then sleep outside the lock:
    # the previous read-modify-write raced under the parallel metadata
    # probes this module itself runs, collapsing the spacing into
    # simultaneous bursts.
    with _THROTTLE_LOCK:
        now = time.monotonic()
        slot = max(now, _LAST_REQUEST_AT + interval)
        _LAST_REQUEST_AT = slot
    remaining = slot - now
    if remaining > 0:
        time.sleep(remaining + random.uniform(0.0, 0.4))


def _get(url: str, referer: str | None = None, retries: int | None = None):
    _throttle()
    headers = dict(HEADERS)
    if referer:
        headers["Referer"] = referer
    response = utils.cf_aware_get(
        url,
        headers=headers,
        timeout=30,
        retries=retries,
    )
    response.raise_for_status()
    return response


def _is_bot_protection_error(error: BaseException) -> bool:
    return isinstance(error, utils.BotProtectionError) or any(
        status in str(error) for status in ("403", "429")
    )


def _fetch_page_via_browser(
    url: str,
) -> tuple[BeautifulSoup, str, str] | None:
    """Render ``url`` in the project's real-browser fallback.

    Returns ``(soup, final_url, raw_html)`` or ``None`` when the browser
    route is unavailable or the page stays challenged. Kept as a thin
    wrapper around :func:`src.browser_fallback.fetch_apkmirror_page` so
    unit tests can patch this seam without a real browser.
    """
    # Check-and-render-and-record runs entirely under the render lock so
    # parallel probes cannot race the negative cache.
    with _BROWSER_RENDER_LOCK:
        failed_at = _BROWSER_FAILED_URLS.get(url)
        if failed_at is not None:
            if time.monotonic() - failed_at < _BROWSER_FAILURE_TTL_SECONDS:
                logging.debug(
                    "APKMirror browser fallback recently challenged for %s; not re-rendering",
                    url,
                )
                return None
            del _BROWSER_FAILED_URLS[url]
        try:
            from src import browser_fallback

            soup, html, final_url = browser_fallback.fetch_apkmirror_page(url)
        except Exception as error:
            if "challenge" in str(error).casefold():
                _BROWSER_FAILED_URLS[url] = time.monotonic()
            logging.warning(
                "APKMirror browser fallback failed at %s: %s", url, error
            )
            return None
        _BROWSER_FAILED_URLS.pop(url, None)
        return soup, final_url, html


def _discovery_page(url: str) -> tuple[BeautifulSoup, str] | None:
    """Fetch an app/search page once per process and stop after a hard block."""
    global _DISCOVERY_BLOCKED
    if url in _DISCOVERY_PAGES:
        # A cached page costs no request, so serve it even after a block:
        # APKMirror's bot protection is path-dependent (app landing pages
        # stay reachable from IPs where search/uploads/release pages are
        # challenged), and discarding already-fetched pages would throw
        # away the one route that still works.
        soup = _DISCOVERY_PAGES[url]
        if soup is None:
            return None
        return soup, _DISCOVERY_FINAL_URLS[url]
    if _DISCOVERY_BLOCKED:
        return None

    try:
        # One retry is enough here: there are multiple discovery routes and
        # repeating the same 403 for every compatible version worsens blocking.
        response = _get(url, retries=2)
        soup = BeautifulSoup(response.content, "html.parser")
        _DISCOVERY_PAGES[url] = soup
        _DISCOVERY_FINAL_URLS[url] = response.url
        return soup, response.url
    except Exception as error:
        if _is_bot_protection_error(error):
            # The HTTP path was challenged, but the same page often
            # renders in a real browser (bot protection is path- and
            # client-dependent). Try the browser route once before
            # giving up on this page; only a browser failure too marks
            # discovery blocked for the rest of the job.
            rendered = _fetch_page_via_browser(url)
            if rendered is not None:
                soup, final_url, _html = rendered
                _DISCOVERY_PAGES[url] = soup
                _DISCOVERY_FINAL_URLS[url] = final_url
                logging.info(
                    "APKMirror discovery page recovered via browser: %s",
                    final_url,
                )
                return soup, final_url
            _DISCOVERY_BLOCKED = True
            logging.warning(
                "APKMirror blocked discovery requests for this job; "
                "switching providers without further request bursts"
            )
        _DISCOVERY_PAGES[url] = None
        logging.warning("APKMirror discovery page failed at %s: %s", url, error)
        return None


def _clean_version(version: str) -> str:
    version = re.sub(r"\s+build\s+\d+$", "", version, flags=re.IGNORECASE)
    version = re.sub(r"\(\d+\)$", "", version)
    return version.strip()


def _version_matches(text: str, version: str) -> bool:
    candidates = {version, version.removesuffix("-release")}
    return any(
        re.search(rf"(?<![\w.]){re.escape(candidate)}(?![\w.])", text)
        for candidate in candidates
        if candidate
    )


def _configured_app_url(config: dict) -> str | None:
    org = config.get("org")
    name = config.get("name")
    if not org or not name:
        return None
    return f"{BASE_URL}/apk/{org}/{name}/"


def _configured_uploads_url(config: dict) -> str | None:
    """Return the app-specific uploads feed, never APKMirror's global feed."""
    name = str(config.get("name") or "").strip()
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", name):
        return None

    configured = str(config.get("uploads_url") or "").strip()
    if configured:
        parsed = urlparse(urljoin(BASE_URL, configured))
        if (
            parsed.scheme == "https"
            and parsed.hostname == "www.apkmirror.com"
            and parsed.path.rstrip("/") == "/uploads"
            and not parsed.fragment
            and parse_qs(parsed.query).get("appcategory") == [name]
        ):
            return parsed.geturl()
        logging.warning(
            "Ignoring unsafe APKMirror uploads_url: %s",
            utils.safe_url_for_log(configured),
        )

    return f"{BASE_URL}/uploads/?{urlencode({'appcategory': name})}"


def _version_slug(version: str) -> str:
    """Convert an APKMirror display version to its release-URL spelling.

    A ``+`` joins the surrounding text instead of separating it: Disney+
    ``26.12.1+rc1-2026.07.15`` is listed as ``26-12-1rc1-2026-07-15``.
    """
    return re.sub(r"[^a-z0-9]+", "-", version.casefold().replace("+", "")).strip("-")


def _configured_release_url(version: str, config: dict) -> str | None:
    org = config.get("org")
    name = config.get("name")
    if not org or not name:
        return None
    release_prefix = str(config.get("release_prefix") or name).strip("-")
    release_slug = f"{release_prefix}-{_version_slug(version)}-release"
    return f"{BASE_URL}/apk/{org}/{name}/{release_slug}/"


def _release_version_candidates(
    version: str,
    titled_version: str | None = None,
) -> list[str]:
    """Return possible parent-release versions for a variant version.

    APKMirror sometimes groups architecture-specific builds such as
    ``3.0.452.1047`` under a parent release named ``3.0.452``.  Probe the
    exact spelling first, then progressively shorter dotted spellings.  The
    release page and selected variant are still validated against the full
    requested version, so a sibling build cannot be selected accidentally.

    Some release titles instead embed the build in the version itself, as
    in ``13.0.1 build 25028``.  Keep that original spelling as a final
    candidate after the established clean-version candidates.
    """
    candidates = [version]
    parts = version.split(".")
    while len(parts) > 3:
        parts = parts[:-1]
        candidates.append(".".join(parts))
    if titled_version:
        titled_version = titled_version.strip()
        if (
            titled_version
            and _clean_version(titled_version) == version
            and titled_version not in candidates
        ):
            candidates.append(titled_version)
    return candidates


def _validated_release_url(
    url: str,
    version: str,
    config: dict,
) -> str | None:
    """Return a release URL only when full variant version and package match."""
    try:
        soup, final_url, text = _release_page(url, retries=2)
        # Parent release titles can omit an architecture/build suffix.  The
        # full variant version must nevertheless occur on the release page.
        if not _version_matches(text, version):
            return None
        package = config.get("package")
        if package and package not in text:
            return None
        return final_url
    except Exception as error:
        logging.info("APKMirror direct release probe failed at %s: %s", url, error)
        return None


def _release_page(
    url: str,
    *,
    retries: int | None = None,
) -> tuple[BeautifulSoup, str, str]:
    cached = _RELEASE_PAGES.get(url)
    if cached:
        return cached
    try:
        response = _get(url, retries=retries)
        value = (
            BeautifulSoup(response.content, "html.parser"),
            response.url,
            response.text,
        )
    except Exception as error:
        if not _is_bot_protection_error(error):
            raise
        # Note: deliberately NOT gated on _DISCOVERY_BLOCKED. That flag
        # records that *discovery* (app/search pages) was blocked; bot
        # protection is path-dependent, so a release page may still
        # render in a browser afterwards — and for apps with a
        # release_prefix (e.g. discord) the release URL is probed first,
        # before any discovery page is even attempted. The per-URL
        # negative cache in _fetch_page_via_browser bounds re-renders.
        # Interactive bot protection on the HTTP path: render the same
        # release page in a real browser instead of giving up. The
        # caller validates the returned page exactly as an HTTP page
        # (full version + package must be present), so a challenged or
        # wrong page is still rejected. A browser failure here does NOT
        # trip _DISCOVERY_BLOCKED: bot protection is path-dependent, and
        # the app-page discovery route may still work even when this
        # release page stays challenged.
        rendered = _fetch_page_via_browser(url)
        if rendered is None:
            raise
        soup, final_url, html = rendered
        value = (soup, final_url, html)
        logging.info(
            "APKMirror release page recovered via browser: %s", final_url
        )
    _RELEASE_PAGES[url] = value
    _RELEASE_PAGES[value[1]] = value
    return value


def _uploads_url(soup: BeautifulSoup, final_url: str) -> str | None:
    anchor = soup.select_one("a[href*='/uploads/'][href*='appcategory=']")
    if not anchor:
        return None
    return urljoin(final_url, anchor["href"])


def _release_links(soup: BeautifulSoup, version: str) -> list[tuple[str, str]]:
    links: list[tuple[str, str]] = []
    seen: set[str] = set()
    for anchor in soup.find_all("a", href=True):
        href = anchor["href"]
        parsed_path = urlparse(urljoin(BASE_URL, href)).path
        if not _RELEASE_HREF_RE.fullmatch(parsed_path):
            continue
        context = anchor.get_text(" ", strip=True)
        row = anchor.find_parent("div", class_=re.compile(r"\btable-row\b"))
        if row:
            context = f"{context} {row.get_text(' ', strip=True)}"
        if not _version_matches(context, version):
            continue
        absolute = urljoin(BASE_URL, href.split("#", 1)[0])
        if absolute not in seen:
            links.append((absolute, context))
            seen.add(absolute)
    return links


def _search_url(query: str) -> str:
    params = urlencode(
        {
            "post_type": "app_release",
            "searchtype": "apk",
            "s": query,
        }
    )
    return f"{BASE_URL}/?{params}"


def _score_release_link(link: tuple[str, str], config: dict) -> int:
    url, context = link
    value = f"{url} {context}".casefold()
    score = 0
    org = (config.get("org") or "").casefold()
    name = (config.get("name") or "").casefold()
    if org and f"/apk/{org}/" in value:
        score += 20
    if name and name in value:
        score += 15
    if " beta" not in value and "-beta-" not in value:
        score += 8
    if not any(marker in value for marker in ("amazon", "f-droid", "fire tv")):
        score += 12
    return score


def _discover_release(version: str, app_name: str, config: dict) -> str | None:
    clean_version = _clean_version(version)
    release_versions = _release_version_candidates(clean_version, version)
    if config.get("release_prefix"):
        for release_version in release_versions:
            configured_release = _configured_release_url(release_version, config)
            if configured_release:
                direct = _validated_release_url(
                    configured_release, clean_version, config
                )
                if direct:
                    logging.info("APKMirror release resolved directly: %s", direct)
                    return direct

    configured_url = _configured_app_url(config)
    if configured_url:
        discovered = _discovery_page(configured_url)
        if discovered:
            soup, _ = discovered
            links = _release_links(
                soup, clean_version
            )
            if links:
                chosen = max(links, key=lambda item: _score_release_link(item, config))
                logging.info("APKMirror release discovered from app page: %s", chosen[0])
                return chosen[0]

    # App landing pages show only the newest release per variant. If the
    # requested compatible version is older, probe APKMirror's deterministic
    # release spelling before issuing broad searches. Doing this after the app
    # page avoids speculative 403s for apps whose release slug includes extra
    # title/version-code segments (for example Nova Launcher).
    for release_version in release_versions:
        configured_release = _configured_release_url(release_version, config)
        # Deliberately NOT gated on _DISCOVERY_BLOCKED: that flag records
        # that app/search discovery pages were bot-challenged, while this
        # deterministic release-URL probe goes through _release_page,
        # which is path-dependent and may still succeed (threads
        # 434.0.0.41.74 exists at its deterministic URL but was never
        # probed because identity-resolution discovery had tripped the
        # block first, 2026-12-11). The probe validates full version and
        # package on the returned page, so a challenged/wrong page is
        # still rejected.
        if configured_release and not config.get("release_prefix"):
            direct = _validated_release_url(
                configured_release, clean_version, config
            )
            if direct:
                logging.info("APKMirror release resolved directly: %s", direct)
                return direct

    # Package search repairs stale publisher/app slugs and also enables
    # APKMirror for apps without a hand-written apps/apkmirror JSON file.
    queries = [
        " ".join(
            value for value in (config.get("package"), clean_version) if value
        ),
        " ".join(
            value for value in (config.get("name"), clean_version) if value
        ),
    ]
    for query in dict.fromkeys(value for value in queries if value):
        discovered = _discovery_page(_search_url(query))
        if discovered:
            soup, _ = discovered
            links = _release_links(
                soup, clean_version
            )
            if links:
                chosen = max(links, key=lambda item: _score_release_link(item, config))
                logging.info(
                    "APKMirror release discovered by search '%s': %s",
                    query,
                    chosen[0],
                )
                return chosen[0]
        if _DISCOVERY_BLOCKED:
            break
    return None


def _variant_score(row_text: str, config: dict, target_arch: str) -> int:
    text = " ".join(row_text.split()).casefold()
    score = 0

    configured_type = str(config.get("type", "APK")).casefold()
    if configured_type in text:
        score += 50
    elif "apk" in text:
        score += 35
    elif "bundle" in text:
        # Bundles are supported: the build pipeline merges them with APKEditor.
        score += 25

    arch = (target_arch or "universal").casefold()
    if arch in text:
        score += 35
    elif "universal" in text:
        score += 30
    elif arch == "universal" and "arm64-v8a" in text:
        score += 20
    elif any(part.strip() in text for part in arch.split("+")):
        score += 15

    dpi = str(config.get("dpi", "nodpi")).casefold()
    if dpi in text:
        score += 20
    elif "nodpi" in text:
        score += 15
    elif re.search(r"\d+(?:-\d+)?dpi", text):
        score += 8

    if "beta" in text:
        score -= 5
    return score


def _variant_version_codes(description: str, version: str) -> list[str]:
    """Android versionCodes printed in one APKMirror variant row.

    Row text is ``<versionName> APK|BUNDLE [shorthand ...]
    <versionCode> <Month D, YYYY> ...``.  Between the type word and
    the code APKMirror prints shorthand that is not the code: a
    four-character hex signing-certificate shorthand (one or more,
    e.g. Gmail ``APK 3891 66160055 ...``) and, for bundles, a split
    count (``BUNDLE 31 S 3891 264665013 ...``).  Taking the first
    number after the type word therefore remembered the signature
    shorthand ``3891`` as the versionCode, a single such vote marked
    the identity verified, and the Play lookup for ``vc=3891`` wasted
    its budget (2026-12-27).

    The primary anchor is the release date: the number immediately
    before ``Month D, YYYY`` is the code.  Without a date, fall back
    to the type word, skipping the split count and every
    four-character hex signature shorthand; the next token must be
    the code itself.  A parenthesised code before the type word is a
    real format; a parenthesised number at row end is not.
    Code length is not used to tell shorthand from code: position
    does that, so a genuine short code before the date still works.
    Taking the first long number in the row is also wrong when the
    versionName itself is a bare number (Sleep as Android
    ``20260616 APK 231105 ...``, 2026-12-10), so the versionName is
    never returned.  Without either anchor, fall back to long
    numbers that are not the versionName itself.
    """
    date_match = re.search(
        r"(?<![\w(])(\d+)\s+"
        r"(?:January|February|March|April|May|June|July|August|"
        r"September|October|November|December)\s+\d{1,2},\s+\d{4}\b",
        description,
    )
    if date_match and date_match.group(1) != version.strip():
        return [date_match.group(1)]
    paren_match = re.search(
        r"\((\d{3,})\)\s*(?:APK|BUNDLE)\b", description, re.I
    )
    if paren_match and paren_match.group(1) != version.strip():
        return [paren_match.group(1)]
    type_match = re.search(r"\b(APK|BUNDLE)\b(.*)", description, re.I | re.S)
    if type_match:
        tokens = type_match.group(2).split()
        index = 0
        if (
            type_match.group(1).upper() == "BUNDLE"
            and len(tokens) >= 2
            and tokens[0].isdigit()
            and tokens[1].upper() == "S"
        ):
            index = 2
        while (
            index < len(tokens)
            and re.fullmatch(r"[0-9a-fA-F]{4}", tokens[index].rstrip(",;"))
            and any(re.fullmatch(r"\d+", t.rstrip(",;")) for t in tokens[index + 1 :])
        ):
            index += 1
        if index < len(tokens) and re.fullmatch(r"\d+", tokens[index]):
            code = tokens[index]
            return [code] if code != version.strip() else []
    stripped = re.sub(r"\(\d+\)", " ", description)
    return [
        token
        for token in re.findall(r"\b\d{5,}\b", stripped)
        if token != version.strip()
    ]


def _select_variant(
    soup: BeautifulSoup,
    version: str,
    config: dict,
    target_arch: str,
    candidate: VersionCandidate | None = None,
) -> str | None:
    candidates: list[tuple[int, str, str]] = []
    for row in soup.select("div.table-row"):
        text = " ".join(row.get_text(" ", strip=True).split())
        if not _version_matches(text, version):
            continue
        anchors = [
            anchor
            for anchor in row.find_all("a", href=True)
            if "apk-download" in anchor["href"]
        ]
        if not anchors:
            continue
        url = urljoin(BASE_URL, anchors[0]["href"])
        candidates.append((_variant_score(text, config, target_arch), url, text))

    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0], reverse=True)
    score, url, description = candidates[0]
    version_codes = _variant_version_codes(description, version)
    if candidate and candidate.code and candidate.code not in version_codes:
        logging.warning(
            "APKMirror variant versionCode mismatch: requested %s, found %s",
            candidate.describe(),
            ", ".join(version_codes) or "none",
        )
        return None
    package = str(config.get("package") or "")
    if package and version_codes:
        remember_version_code(package, version, version_codes[0])
        logging.info(
            "APKMirror discovered versionCode %s for %s %s",
            version_codes[0],
            package,
            version,
        )
    logging.info(
        "APKMirror selected variant (score=%d): %s [%s]",
        score,
        url,
        description[:180],
    )
    return url


def _direct_link_url(soup: BeautifulSoup, page_url: str) -> str | None:
    """Final file URL when a page already is the keyed download page."""
    direct = soup.select_one("a#download-link[href]")
    if direct:
        return urljoin(page_url, direct["href"])
    return None


def _keyed_page_url(soup: BeautifulSoup, page_url: str) -> str | None:
    """Keyed download page URL linked from a variant page, if present."""
    button = (
        soup.select_one("a.downloadButton[href]")
        or soup.select_one("a[href*='/download/?key=']")
    )
    if not button:
        return None
    return urljoin(page_url, button["href"])


def _final_link_url(soup: BeautifulSoup, page_url: str) -> str | None:
    """Final file URL from a keyed download page.

    The keyed page's real target is the theme's download.php endpoint
    (traced live: /wp-content/themes/APKMirror/download.php?id=&key=);
    it sits inside a notes paragraph without a stable id, so match the
    endpoint itself before the generic nofollow fallback.
    """
    direct = (
        soup.select_one("a#download-link[href]")
        or soup.select_one("a[href*='download.php']")
        or soup.select_one("a[rel='nofollow'][href]")
    )
    if not direct:
        return None
    return urljoin(page_url, direct["href"])


class _RenderedResponse:
    """Response-shaped stand-in for a browser-rendered page."""

    def __init__(self, html: str, url: str) -> None:
        self.content = html.encode("utf-8", errors="replace")
        self.url = url


def _get_with_browser_recovery(url: str, referer: str | None = None):
    """``_get`` plus one browser render when the page itself is challenged.

    The variant and keyed download pages are as bot-protected as the
    discovery pages, but this final leg previously used bare HTTP only:
    a 403 there discarded every candidate even though the project's
    browser fallback renders the same pages fine elsewhere. Only a
    browser failure too propagates the bot-protection error.
    """
    try:
        return _get(url, referer=referer)
    except utils.BotProtectionError:
        rendered = _fetch_page_via_browser(url)
        if rendered is None:
            raise
        _soup, final_url, html = rendered
        return _RenderedResponse(html, final_url)


def _final_download_link(variant_url: str) -> DownloadSpec:
    variant = _get_with_browser_recovery(variant_url)
    soup = BeautifulSoup(variant.content, "html.parser")

    # On some layouts the variant page is already the final keyed page.
    direct_url = _direct_link_url(soup, variant.url)
    if direct_url:
        return DownloadSpec(
            url=direct_url,
            headers={"Referer": variant.url},
        )

    keyed_url = _keyed_page_url(soup, variant.url)
    if not keyed_url:
        raise ValueError("APKMirror variant page has no download button")

    keyed = _get_with_browser_recovery(keyed_url, referer=variant.url)
    keyed_soup = BeautifulSoup(keyed.content, "html.parser")
    final_url = _final_link_url(keyed_soup, keyed.url)
    if not final_url:
        raise ValueError("APKMirror keyed page has no final download link")
    return DownloadSpec(
        url=final_url,
        headers={"Referer": keyed.url},
    )


def get_download_link(
    version: str,
    app_name: str,
    config: dict,
    arch: str | None = None,
) -> DownloadSpec | None:
    return get_download_link_for_candidate(
        VersionCandidate(name=_clean_version(version)),
        app_name,
        config,
        arch=arch,
    )


def get_download_link_for_candidate(
    candidate: VersionCandidate,
    app_name: str,
    config: dict,
    arch: str | None = None,
) -> DownloadSpec | None:
    clean_version = _clean_version(candidate.name)
    release_url = _discover_release(candidate.name, app_name, config)
    if not release_url:
        logging.warning(
            "APKMirror release not found for %s %s", app_name, clean_version
        )
        return None

    try:
        soup, _, release_text = _release_page(release_url)
        if not _version_matches(release_text, clean_version):
            raise ValueError("release page does not contain requested variant version")
        package = config.get("package")
        if package and package not in release_text:
            raise ValueError(
                f"release package does not match requested package '{package}'"
            )
        target_arch = arch or config.get("arch", "universal")
        variant_url = _select_variant(
            soup,
            clean_version,
            config,
            target_arch,
            candidate=candidate,
        )
        if not variant_url:
            raise ValueError("release contains no compatible downloadable variant")
        return _final_download_link(variant_url)
    except utils.BotProtectionError:
        # The downloader must stop trying further compatible versions on this
        # host and move to the next provider immediately.
        raise
    except Exception as error:
        logging.warning(
            "APKMirror download flow failed for %s %s: %s",
            app_name,
            clean_version,
            error,
        )
        return None


def _config_for_package(package: str) -> tuple[str, dict] | None:
    """Return the configured APKMirror app whose package ID matches, if any."""
    config_dir = Path("apps") / "apkmirror"
    if not config_dir.is_dir():
        return None
    for config_path in sorted(config_dir.glob("*.json")):
        try:
            config = json.loads(config_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(config, dict) and str(config.get("package") or "") == package:
            return config_path.stem, config
    return None


def _release_version_code(
    version: str,
    app_name: str,
    config: dict,
) -> str | None:
    """Return the versionCode printed in the best-matching variant row.

    This applies exactly the row filtering, scoring, and code extraction the
    download flow uses in ``_select_variant``, so identity resolution and the
    eventual download agree on which build a versionName refers to.
    """
    clean_version = _clean_version(version)
    release_url = _discover_release(version, app_name, config)
    if not release_url:
        return None
    soup, _, release_text = _release_page(release_url)
    if not _version_matches(release_text, clean_version):
        return None
    package = config.get("package")
    if package and package not in release_text:
        return None
    target_arch = config.get("arch", "universal")
    rows: list[tuple[int, str]] = []
    for row in soup.select("div.table-row"):
        text = " ".join(row.get_text(" ", strip=True).split())
        if not _version_matches(text, clean_version):
            continue
        if not any(
            "apk-download" in anchor["href"]
            for anchor in row.find_all("a", href=True)
        ):
            continue
        rows.append((_variant_score(text, config, target_arch), text))
    if not rows:
        return None
    rows.sort(key=lambda item: item[0], reverse=True)
    version_codes = _variant_version_codes(rows[0][1], clean_version)
    # Diagnostic: log the exact row the code was read from, so a
    # shorthand token mistaken for the code (Gmail ``3891``,
    # 2026-12-27) is visible in the log instead of only downstream.
    logging.info(
        "APKMirror release versionCode row for %s %s: code=%s row=%r",
        app_name,
        clean_version,
        version_codes[0] if version_codes else "none",
        rows[0][1][:240],
    )
    return version_codes[0] if version_codes else None


def resolve_candidate_identities(
    package: str,
    candidates: list[VersionCandidate],
) -> list[VersionCandidate]:
    """Enrich exact patch versionNames with APKMirror Android versionCodes."""
    if not package or not candidates:
        return list(candidates)

    found = _config_for_package(package)
    if found is None:
        # APKMirror search is package-addressable, so an app without a
        # hand-written config can still be resolved from the package ID.
        app_name, config = package, {"name": package, "package": package}
    else:
        app_name, config = found

    resolved = list(candidates)
    for index, requested in enumerate(candidates):
        if requested.code:
            continue
        try:
            code = _release_version_code(requested.name, app_name, config)
        except utils.BotProtectionError:
            # Fail fast: the circuit breaker has marked this host, and the
            # orchestrator should move on instead of probing further.
            raise
        except Exception as error:
            logging.info(
                "APKMirror versionCode lookup failed for %s %s: %s",
                package,
                requested.name,
                error,
            )
            continue
        if not code:
            continue
        resolved[index] = VersionCandidate(
            name=requested.name,
            code=code,
            raw=requested.raw,
        )
        remember_version_code(package, requested.name, code)
        logging.info(
            "✓ APKMirror resolved patch-required Android identity %s -> %s",
            requested.describe(),
            resolved[index].describe(),
        )
    return resolved


def get_latest_version(app_name: str, config: dict) -> str | None:
    # RC-B B-14: the registered provider is apkmirror_latest, whose
    # same-named function shadows this base implementation in production.
    # This copy is retained for direct callers/tests only.
    sources: list[str] = []
    uploads_url = _configured_uploads_url(config)
    if uploads_url:
        sources.append(uploads_url)
    configured_url = _configured_app_url(config)
    if configured_url:
        sources.append(configured_url)
    sources.extend(
        _search_url(query)
        for query in dict.fromkeys(
            value
            for value in (config.get("package"), config.get("name"), app_name)
            if value
        )
    )

    for url in dict.fromkeys(sources):
        discovered = _discovery_page(url)
        if discovered:
            soup, final_url = discovered
            uploads = _uploads_url(soup, final_url)
            if uploads:
                uploads_page = _discovery_page(uploads)
                if uploads_page:
                    soup, _ = uploads_page
            versions = _versions_from_release_anchors(soup, config)
            latest = utils.get_highest_version(versions)
            if latest:
                return latest
        if _DISCOVERY_BLOCKED:
            break
    return None


def _versions_from_release_anchors(
    soup: BeautifulSoup,
    config: dict,
) -> list[str]:
    """Extract versions only from release links belonging to this app."""
    configured_name = str(config.get("name") or "").casefold()
    versions: list[str] = []
    seen_links: set[str] = set()
    for anchor in soup.find_all("a", href=True):
        absolute = urljoin(BASE_URL, anchor["href"].split("#", 1)[0])
        path = urlparse(absolute).path
        if not _RELEASE_HREF_RE.fullmatch(path):
            continue
        parts = path.strip("/").split("/")
        if configured_name and len(parts) >= 3 and parts[2].casefold() != configured_name:
            continue
        if absolute in seen_links:
            continue
        text = anchor.get_text(" ", strip=True)
        matches = re.findall(r"(?<!\d)(\d+(?:\.\d+)+)(?!\d)", text)
        if matches:
            versions.append(matches[-1])
            seen_links.add(absolute)
    return list(dict.fromkeys(versions))
