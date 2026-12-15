"""APKCombo provider with exact package/version matching."""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from urllib.parse import parse_qs, urljoin, urlparse

from bs4 import BeautifulSoup

from src import utils
from src.versioning import VersionCandidate, remember_version_code


HEADERS = {
    "Accept-Language": "en-US,en;q=0.9",
    "Referer": "https://apkcombo.com/",
}


def _slug(app_name: str, config: dict) -> str:
    return (config.get("name") or app_name).strip().lower().replace("_", "-")


def _old_versions_url(app_name: str, config: dict) -> str:
    return (
        f"https://apkcombo.com/{_slug(app_name, config)}/"
        f"{config['package']}/old-versions/"
    )


def _versions_page(app_name: str, config: dict):
    response = utils.cf_aware_get(
        _old_versions_url(app_name, config),
        headers=HEADERS,
        timeout=30,
    )
    response.raise_for_status()
    # APKCombo canonicalizes an arbitrary slug using the package ID. Confirm
    # the final URL still belongs to the requested package.
    if f"/{config['package']}/" not in response.url:
        raise ValueError(
            f"apkcombo: package mismatch after redirect for '{config['package']}'"
        )
    return response


def _version_anchors(soup: BeautifulSoup, version: str | None = None):
    for anchor in soup.select("a.ver-item[href]"):
        text = anchor.get_text(" ", strip=True)
        if version is None or re.search(
            rf"(?<![\w.]){re.escape(version)}(?![\w.])", text
        ):
            yield anchor


def _anchor_candidate(anchor) -> VersionCandidate | None:
    text = anchor.get_text(" ", strip=True)
    matches = re.findall(r"(?<!\d)(\d+)\s+\((\d[^()]*)\)", text)
    if not matches:
        return None
    code, name = matches[-1]
    return VersionCandidate(name=name, code=code, raw=text)


def _config_for_package(package: str) -> tuple[str, dict] | None:
    """Return the configured APKCombo app whose package ID matches, if any."""
    config_dir = Path("apps") / "apkcombo"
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


_VERCODE_RE = re.compile(r'<span class="vercode">\((\d+)\)</span>')
_VERNAME_RE = re.compile(r'<span class="vername">([^<]*)</span>')


def _version_page_code(url: str, referer: str, version: str) -> str | None:
    """Return the versionCode printed on a per-version download page.

    APKCombo's legacy per-version pages state the release identity as
    ``<span class="vername">App 1.2.3</span>`` plus
    ``<span class="vercode">(12345)</span>``. The code is accepted only when
    the page's own versionName agrees with the requested one, so a stale or
    canonicalized link cannot donate another release's code.
    """
    response = utils.cf_aware_get(
        url,
        headers={**HEADERS, "Referer": referer},
        timeout=30,
    )
    response.raise_for_status()
    html = response.content.decode("utf-8", "ignore")
    code_match = _VERCODE_RE.search(html)
    if not code_match:
        return None
    name_match = _VERNAME_RE.search(html)
    if name_match and version not in name_match.group(1):
        return None
    return code_match.group(1)


def resolve_candidate_identities(
    package: str,
    candidates: list[VersionCandidate],
) -> list[VersionCandidate]:
    """Enrich exact patch versionNames with APKCombo Android versionCodes.

    Two legacy markup routes carry the code: the old-versions list anchors
    themselves (parsed by ``_anchor_candidate``) and, when an anchor names
    the version without embedding its code, the per-version page it links
    to. APKCombo's current archive markup exposes versionNames only, so
    candidates pass through unchanged when no code-bearing element exists.
    """
    if not package or not candidates:
        return list(candidates)

    found = _config_for_package(package)
    if found is None:
        # APKCombo canonicalizes an arbitrary slug using the package ID, so
        # an app without a hand-written config can still be resolved.
        app_name, config = package, {"name": package, "package": package}
    else:
        app_name, config = found

    try:
        response = _versions_page(app_name, config)
    except utils.BotProtectionError:
        # Fail fast: the circuit breaker has marked this host, and the
        # orchestrator should move on instead of probing further.
        raise
    except Exception as error:
        logging.info("APKCombo identity lookup failed for %s: %s", package, error)
        return list(candidates)

    anchors = list(_version_anchors(BeautifulSoup(response.content, "html.parser")))
    resolved = list(candidates)
    for index, requested in enumerate(candidates):
        if requested.code:
            continue
        code = None
        for anchor in anchors:
            identity = _anchor_candidate(anchor)
            if identity is not None:
                if requested.matches(identity.name, identity.code):
                    code = identity.code
                    break
                continue
            if not re.search(
                rf"(?<![\w.]){re.escape(requested.name)}(?![\w.])",
                anchor.get_text(" ", strip=True),
            ):
                continue
            try:
                code = _version_page_code(
                    urljoin(response.url, anchor["href"]),
                    response.url,
                    requested.name,
                )
            except utils.BotProtectionError:
                raise
            except Exception as error:
                logging.info(
                    "APKCombo version page lookup failed for %s %s: %s",
                    package,
                    requested.name,
                    error,
                )
                continue
            if code:
                break
        if not code:
            continue
        resolved[index] = VersionCandidate(
            name=requested.name,
            code=code,
            raw=requested.raw,
        )
        remember_version_code(package, requested.name, code)
        logging.info(
            "✓ APKCombo resolved patch-required Android identity %s -> %s",
            requested.describe(),
            resolved[index].describe(),
        )
    return resolved


def _sort_version_candidates(
    versions: list[VersionCandidate],
) -> list[VersionCandidate]:
    """Newest first, deterministically (batch-7 handoff).

    Name alone left same-name candidates in page order, so a
    code-only hotfix could lose to an older build depending on
    listing order; the code (then the raw spelling) breaks ties.
    """
    return sorted(
        versions,
        key=lambda item: (
            utils.normalize_version(item.name),
            int(item.code) if str(item.code or "").isdigit() else -1,
            item.name,
            str(item.code or ""),
        ),
        reverse=True,
    )


def get_latest_version(app_name: str, config: dict) -> str | None:
    try:
        response = _versions_page(app_name, config)
        soup = BeautifulSoup(response.content, "html.parser")
        rows = list(_version_rows(soup))
        if rows:
            for name, _data_version, _href, is_latest in rows:
                if is_latest:
                    return name
            return rows[0][0]
        versions: list[VersionCandidate] = []
        for anchor in _version_anchors(soup):
            candidate = _anchor_candidate(anchor)
            if candidate:
                versions.append(candidate)
        if not versions:
            return None
        return _sort_version_candidates(versions)[0].name
    except Exception as error:
        logging.warning("apkcombo: latest version lookup failed for %s: %s", app_name, error)
        return None


def get_download_link(version: str, app_name: str, config: dict) -> str | None:
    response = _versions_page(app_name, config)
    soup = BeautifulSoup(response.content, "html.parser")
    version_anchor = next(_version_anchors(soup, version), None)
    if version_anchor is not None:
        return _download_from_anchor(version_anchor, response, version, app_name, config)
    row_href = _find_row_href(soup, version)
    if row_href is None:
        raise ValueError(f"apkcombo: version '{version}' not found for {app_name}")
    return _download_from_page(
        urljoin(response.url, row_href),
        response.url,
        version,
        app_name,
        config,
    )


def get_download_link_for_candidate(
    candidate: VersionCandidate, app_name: str, config: dict
) -> str | None:
    response = _versions_page(app_name, config)
    soup = BeautifulSoup(response.content, "html.parser")
    version_anchor = None
    for anchor in _version_anchors(soup):
        identity = _anchor_candidate(anchor)
        if identity and candidate.matches(identity.name, identity.code):
            version_anchor = anchor
            break
    if version_anchor is not None:
        return _download_from_anchor(
            version_anchor,
            response,
            candidate.describe(),
            app_name,
            config,
        )
    # Current markup publishes versionNames only, so rows are matched on the
    # exact name (or a provider alias). The downloaded APK's manifest is
    # verified downstream, as with every other provider.
    aliases = candidate.aliases("apkcombo")
    row_href = None
    for name, data_version, href, _is_latest in _version_rows(soup):
        if name == candidate.name or name in aliases or data_version in aliases:
            row_href = href
            break
    if row_href is None:
        raise ValueError(
            f"apkcombo: version '{candidate.describe()}' not found for {app_name}"
        )
    return _download_from_page(
        urljoin(response.url, row_href),
        response.url,
        candidate.describe(),
        app_name,
        config,
    )


def _download_from_anchor(
    version_anchor,
    response,
    version: str,
    app_name: str,
    config: dict,
) -> str:
    variant_url = urljoin(response.url, version_anchor["href"])
    variant = utils.cf_aware_get(
        variant_url,
        headers={**HEADERS, "Referer": response.url},
        timeout=30,
    )
    variant.raise_for_status()
    variant_soup = BeautifulSoup(variant.content, "html.parser")
    candidates = variant_soup.select("a[href*='/r2?u=']")
    if not candidates:
        raise ValueError(
            f"apkcombo: no downloadable variant for {app_name} {version}"
        )

    requested_arch = config.get("arch")
    if requested_arch and requested_arch != "universal":
        preferred = [
            anchor
            for anchor in candidates
            if requested_arch in anchor.parent.get_text(" ", strip=True)
        ]
        if preferred:
            candidates = preferred

    redirect_url = urljoin(variant.url, candidates[0]["href"])
    direct_urls = parse_qs(urlparse(redirect_url).query).get("u", [])
    if not direct_urls:
        raise ValueError("apkcombo: signed download URL is missing")
    direct_url = direct_urls[0]
    parsed = urlparse(direct_url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("apkcombo: rejected invalid signed download URL")
    return direct_url


# --- Current (2026) archive markup -------------------------------------------
#
# The redesigned site dropped ``a.ver-item`` entirely. The old-versions page
# now renders one ``.ak-ver-row`` per retained release (retention is much
# smaller than before; some apps list only the latest release). Each row's
# ``data-version`` is either the bare versionName or a composite
# ``"<token> (<versionName>)"`` string, and its anchor leads to a page that
# carries a ``<form id="nu-download-request" method="post">`` with a hidden
# ``soqplay_download_file`` token. Posting that token back to the same page
# URL answers ``303 See Other`` with the signed file URL in ``Location``
# (served from a download host such as ``dl.dlapk.net``). No checkin token
# or cookie is required.
#
# One quirk, verified live: the gateway rejects the token POST when it
# arrives with the shared session's impersonated Chrome profile (empty
# ``wp_die`` 403), while a plain client sending an ordinary browser
# User-Agent is accepted. The download page GET is unaffected, but the
# token is treated as one flow, so both requests use a dedicated
# non-impersonated session (see ``_plain_session``).

_COMPOSITE_VERSION_RE = re.compile(r"^(?P<token>\S+)\s+\((?P<name>[^()]*)\)$")
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_POST_RETRYABLE_STATUSES = frozenset({408, 425, 429, 500, 502, 503, 504})


def _row_name(data_version: str) -> tuple[str, str]:
    """Split a row's ``data-version`` into (leading token, versionName)."""
    value = (data_version or "").strip()
    match = _COMPOSITE_VERSION_RE.match(value)
    if match:
        return match.group("token"), match.group("name").strip()
    return value, value


def _version_rows(soup: BeautifulSoup):
    """Yield (versionName, data_version, page href, is_latest) per row."""
    for row in soup.select(".ak-ver-row"):
        data_version = (row.get("data-version") or "").strip()
        if not data_version:
            continue
        anchor = row.select_one("a.ak-ver-row__v[href]") or row.select_one("a[href]")
        if anchor is None:
            continue
        _token, name = _row_name(data_version)
        if not name:
            continue
        is_latest = "is-latest" in (row.get("class") or [])
        yield name, data_version, anchor["href"], is_latest


def _find_row_href(soup: BeautifulSoup, version: str) -> str | None:
    """Return the page href of the row naming ``version``, if listed.

    A row matches when the requested string equals its versionName, its
    full ``data-version`` string, or the composite's leading token (some
    callers pass the token form, e.g. Nova's ``90400``).
    """
    wanted = (version or "").strip()
    if not wanted:
        return None
    for name, data_version, href, _is_latest in _version_rows(soup):
        token, _name = _row_name(data_version)
        if wanted in (name, data_version, token):
            return href
    return None


def _select_download_form(soup: BeautifulSoup, config: dict):
    """Pick the token-bearing download form, preferring an arch match."""
    forms = []
    for form in soup.select("form"):
        field = form.select_one('input[name="soqplay_download_file"]')
        if field is None or not (field.get("value") or "").strip():
            continue
        panel = form.find_parent("section") or form
        arch_element = panel.select_one(".ak-dlpanel__arch")
        arch_text = arch_element.get_text(" ", strip=True) if arch_element else ""
        forms.append((arch_text, form))
    if not forms:
        return None
    requested_arch = config.get("arch")
    if requested_arch and requested_arch != "universal":
        for arch_text, form in forms:
            if requested_arch in arch_text:
                return form
    return forms[0][1]


_DOWNLOAD_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


def _plain_session():
    """Non-impersonated session for the download-gateway flow."""
    from curl_cffi import requests as curl_requests

    return curl_requests.Session(headers={"User-Agent": _DOWNLOAD_UA})


def _raise_if_bot_blocked(response, url: str) -> None:
    """Apply the shared circuit breaker to a plain-session response."""
    if utils.is_bot_challenge(response) or response.status_code == 403:
        hostname = (urlparse(url).hostname or "").casefold()
        if hostname:
            utils._BLOCKED_HOSTS.add(hostname)
        status = response.status_code
        response.close()
        raise utils.BotProtectionError(
            f"interactive bot protection returned HTTP {status} "
            f"for {utils.safe_url_for_log(url)}"
        )


def _download_from_page(
    page_url: str,
    referer: str,
    version: str,
    app_name: str,
    config: dict,
) -> str:
    """Resolve the signed file URL behind a current-markup download page."""
    hostname = (urlparse(page_url).hostname or "").casefold()
    if hostname in utils._BLOCKED_HOSTS:
        raise utils.BotProtectionError(
            f"interactive bot protection already detected for {hostname}"
        )
    plain = _plain_session()
    for attempt in range(2):
        page = plain.get(
            page_url,
            headers={**HEADERS, "Referer": referer},
            timeout=30,
        )
        _raise_if_bot_blocked(page, page_url)
        page.raise_for_status()
        soup = BeautifulSoup(page.content, "html.parser")
        form = _select_download_form(soup, config)
        if form is None:
            raise ValueError(
                f"apkcombo: no downloadable variant for {app_name} {version}"
            )
        token = form.select_one('input[name="soqplay_download_file"]')["value"].strip()
        action = (form.get("action") or "").strip()
        post_url = (
            urljoin(page.url, action) if action and not action.startswith("#") else page.url
        )
        response = plain.post(
            post_url,
            data={"soqplay_download_file": token},
            headers={**HEADERS, "Referer": page.url},
            timeout=30,
            allow_redirects=False,
        )
        _raise_if_bot_blocked(response, post_url)
        if response.status_code in _REDIRECT_STATUSES:
            location = response.headers.get("Location")
            response.close()
            if not location:
                raise ValueError("apkcombo: signed download URL is missing")
            direct_url = urljoin(post_url, location)
            parsed = urlparse(direct_url)
            if parsed.scheme != "https" or not parsed.hostname:
                raise ValueError("apkcombo: rejected invalid signed download URL")
            return direct_url
        status = response.status_code
        response.close()
        if status in _POST_RETRYABLE_STATUSES and attempt == 0:
            # Re-fetch the page so the retry posts a fresh token.
            logging.warning(
                "apkcombo: download request for %s %s returned HTTP %s; "
                "retrying with a fresh token",
                app_name,
                version,
                status,
            )
            continue
        raise ValueError(
            f"apkcombo: download request for {app_name} {version} "
            f"failed with HTTP {status}"
        )
    raise ValueError(
        f"apkcombo: download request for {app_name} {version} did not complete"
    )
