import base64
import hashlib
import hmac
import json
import logging
import re
import secrets
import time
from datetime import datetime, timezone
from urllib.parse import urlencode, urljoin

from bs4 import BeautifulSoup

from src import utils
from src.versioning import (
    VersionCandidate,
    parse_candidate,
    version_name_order_key,
)


_API_BASE = "https://www.uptodown.app/eapi"
# Reverse-engineered by the maintained justapk Uptodown provider from the
# Uptodown Android client. Keep this isolated so failures fall back to the
# existing public-page discovery path.
_APIKEY_SECRET = "$(=a%·!45J&S"
_DALVIK_UA = (
    "Dalvik/2.1.0 (Linux; U; Android 14; SM-G955F Build/AP2A.240805.005)"
)
# Bounds for the compatible-versions scan in
# _api_download_link_for_candidate. These mirror the limits the exact
# resolver (src/uptodown_exact.py) already applies to the same endpoint, so
# a release only reachable on a later history page is not silently missed
# when the legacy path is the one that ends up serving a download.
_API_VERSIONS_PAGE_LIMIT = 50
_API_VERSIONS_MAX_PAGES = 20


def _natural_version_key(version: str) -> tuple:
    """Canonical version order (src.versioning), natural fallback.

    D-04: a private natural key ordered ``26.22.0+rc3`` above the
    plain release while every other system ranked it below.
    Unorderable names keep the old natural token order.
    """
    key = version_name_order_key(version)
    if key is not None:
        return (1, key, ())
    return (0, ((0,), 0, 0), tuple(
        (0, int(part)) if part.isdigit() else (1, part.casefold())
        for part in re.findall(r"\d+|[^\d]+", version)
    ))


def _entry_candidate(entry: dict) -> VersionCandidate | None:
    return parse_candidate(str(entry.get("version", "")))


def _entry_matches(entry: dict, version: str) -> bool:
    identity = _entry_candidate(entry)
    if identity is None:
        return str(entry.get("version", "")) == version
    return version in {
        identity.name,
        identity.code,
        str(entry.get("version", "")),
    }


def _entry_matches_candidate(entry: dict, candidate: VersionCandidate) -> bool:
    identity = _entry_candidate(entry)
    if identity is None:
        return candidate.code is None and candidate.name == str(
            entry.get("version", "")
        )
    return candidate.matches(identity.name, identity.code)


def _generate_api_key(now: datetime | None = None) -> str:
    """Generate Uptodown Android client's hourly API key."""
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    now = now.astimezone(timezone.utc)
    epoch_ms = int(now.timestamp() * 1000)
    offset_ms = now.minute * 60000 + now.second * 1000 + now.microsecond // 1000
    hour_epoch = (epoch_ms - offset_ms) // 1000
    raw = _APIKEY_SECRET + str(hour_epoch)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _api_headers() -> dict[str, str]:
    return {
        "User-Agent": _DALVIK_UA,
        "Identificador": "Uptodown_Android",
        "Identificador-Version": "707",
        "APIKEY": _generate_api_key(),
    }


# The current Uptodown Android client (as also used by Obtainium) no longer
# relies on the hourly APIKEY alone: it exchanges an HMAC-signed anonymous
# identifier for a short-lived bearer token at /eapi/auth/token and sends it
# as an Authorization header. Keep the APIKEY scheme as the primary path and
# fall back to the bearer flow only when the API rejects a request with
# 401/403, so a client-auth rotation cannot silently kill every eAPI route
# (app id, version history, download URLs) at once.
_BEARER_HMAC_KEY = "MDGMXUMdvHJBG/vjdFgmqX6LUdy7ecfwvYNd0gyfOCs="
_BEARER_CLIENT_VERSION = "739"
_BEARER_UA = (
    "Dalvik/2.1.0 (Linux; U; Android 16; Pixel 8 Pro Build/BP4A.260205.001)"
)
_bearer_cache: tuple[str, float] | None = None


def _decode_jwt_expiry(token: str) -> float | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        payload = parts[1] + "=" * (-len(parts[1]) % 4)
        claims = json.loads(base64.urlsafe_b64decode(payload.encode("ascii")))
    except Exception:
        return None
    exp = claims.get("exp") if isinstance(claims, dict) else None
    return float(exp) if isinstance(exp, (int, float)) else None


def _fetch_bearer_token() -> str | None:
    """Authenticate anonymously like the current Uptodown Android client."""
    global _bearer_cache
    now = time.time()
    if _bearer_cache and _bearer_cache[1] - 60 > now:
        return _bearer_cache[0]
    identifier = secrets.token_hex(8)
    timestamp = str(int(now))
    signature = hmac.new(
        _BEARER_HMAC_KEY.encode("utf-8"),
        timestamp.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    body = urlencode(
        {
            "identifier": identifier,
            "id_plataforma": "13",
            "lang": "en",
            "unixtime": timestamp,
            "hmac": signature,
        }
    )
    try:
        from src import session as current_session

        response = current_session.post(
            f"{_API_BASE}/auth/token?identifier={identifier}",
            data=body,
            headers={
                "User-Agent": _BEARER_UA,
                "Identificador": "Uptodown_Android",
                "Identificador-Version": _BEARER_CLIENT_VERSION,
                "Content-Type": "application/x-www-form-urlencoded",
            },
            timeout=30,
        )
        if response.status_code != 200:
            logging.info(
                "Uptodown bearer auth status=%s", response.status_code
            )
            return None
        payload = response.json()
        token = payload.get("token") if isinstance(payload, dict) else None
        if not isinstance(token, str) or not token:
            return None
        _bearer_cache = (token, _decode_jwt_expiry(token) or now + 600)
        return token
    except Exception as error:
        logging.info(
            "Uptodown bearer auth failed: %s", utils.safe_text_for_log(error)
        )
        return None


def _api_get(path: str):
    response = utils.cf_aware_get(
        f"{_API_BASE}{path}",
        headers=_api_headers(),
    )
    if response.status_code not in (401, 403):
        return response
    token = _fetch_bearer_token()
    if not token:
        return response
    logging.info(
        "Uptodown API retrying with bearer auth after status=%s",
        response.status_code,
    )
    # The token was minted by a request identifying as the current client
    # (version _BEARER_CLIENT_VERSION, _BEARER_UA). The retry must present
    # that same identity: mixing the bearer token with the legacy APIKEY
    # identity (client 707, older UA) can make the server reject a token it
    # would otherwise accept. Current reference clients (Obtainium, the
    # official app) use one consistent identity for every eAPI request.
    headers = {
        "User-Agent": _BEARER_UA,
        "Identificador": "Uptodown_Android",
        "Identificador-Version": _BEARER_CLIENT_VERSION,
        "Authorization": f"Bearer {token}",
    }
    return utils.cf_aware_get(
        f"{_API_BASE}{path}",
        headers=headers,
    )


def _payload_shape(payload) -> str:
    """Describe API structure without logging response values."""
    if isinstance(payload, dict):
        return "dict keys=" + ",".join(sorted(str(key) for key in payload.keys()))
    if isinstance(payload, list):
        return f"list len={len(payload)}"
    return type(payload).__name__


def _api_app_id(package: str) -> int | str | None:
    """Resolve an Uptodown app id without accepting a near package match."""
    response = _api_get(f"/apps/byPackagename/{package}")
    logging.info(
        "Uptodown API byPackagename status=%s package=%s",
        response.status_code,
        package,
    )
    if response.status_code == 200:
        payload = response.json()
        logging.info("Uptodown API byPackagename payload=%s", _payload_shape(payload))
        app = payload.get("data", payload) if isinstance(payload, dict) else None
        if isinstance(app, dict):
            logging.info(
                "Uptodown API byPackagename data keys=%s",
                ",".join(sorted(str(key) for key in app.keys())),
            )
            app_id = app.get("appID") or app.get("id")
            if app_id:
                logging.info("Uptodown API resolved app id from package endpoint")
                return app_id

    response = _api_get(
        f"/v2/apps/search/{package}?page[limit]=5&page[offset]=0"
    )
    logging.info(
        "Uptodown API package search status=%s package=%s",
        response.status_code,
        package,
    )
    if response.status_code != 200:
        return None
    payload = response.json()
    logging.info("Uptodown API package search payload=%s", _payload_shape(payload))
    entries = payload.get("data", []) if isinstance(payload, dict) else []
    if isinstance(entries, dict):
        logging.info(
            "Uptodown API package search data keys=%s",
            ",".join(sorted(str(key) for key in entries.keys())),
        )
        entries = entries.get("results", entries.get("items", []))
    if not isinstance(entries, list):
        logging.info(
            "Uptodown API package search entries type=%s",
            type(entries).__name__,
        )
        return None

    logging.info("Uptodown API package search entries=%d", len(entries))
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        entry_package = entry.get("packageName") or entry.get("packagename")
        if str(entry_package or "") != package:
            continue
        app_id = entry.get("appID") or entry.get("id")
        if app_id:
            logging.info("Uptodown API package search found exact package match")
            return app_id
    logging.info("Uptodown API package search found no exact package match")
    return None


def _api_download_link_for_candidate(
    package: str, candidate: VersionCandidate
) -> str | None:
    """Resolve an exact package/version through Uptodown's current eAPI.

    The API is package-addressed, so unlike HTML slug discovery it can prove we
    are looking at the requested application before selecting a release. The
    caller still performs the repository's normal manifest identity validation
    after download.
    """
    if not package:
        return None

    app_id = _api_app_id(package)
    if not app_id:
        logging.info("Uptodown API could not resolve app id for %s", package)
        return None

    target: dict | None = None
    visible: list[str] = []
    total_entries = 0
    offset = 0
    for _page in range(_API_VERSIONS_MAX_PAGES):
        response = _api_get(
            f"/v3/app/{app_id}/device/1/compatible/versions"
            f"?page[limit]={_API_VERSIONS_PAGE_LIMIT}&page[offset]={offset}"
        )
        logging.info(
            "Uptodown API compatible versions status=%s package=%s offset=%s",
            response.status_code,
            package,
            offset,
        )
        if response.status_code != 200:
            return None
        payload = response.json()
        logging.info(
            "Uptodown API compatible versions payload=%s",
            _payload_shape(payload),
        )
        versions = payload.get("data", []) if isinstance(payload, dict) else []
        if not isinstance(versions, list):
            logging.info(
                "Uptodown API compatible versions data type=%s",
                type(versions).__name__,
            )
            return None

        total_entries += len(versions)
        if not visible:
            visible = [
                str(entry.get("version", ""))
                for entry in versions[:10]
                if isinstance(entry, dict)
            ]
        target = next(
            (
                entry
                for entry in versions
                if isinstance(entry, dict)
                and _entry_matches_candidate(entry, candidate)
            ),
            None,
        )
        if target is not None or len(versions) < _API_VERSIONS_PAGE_LIMIT:
            break
        offset += _API_VERSIONS_PAGE_LIMIT

    logging.info("Uptodown API compatible versions entries=%d", total_entries)
    if target is None:
        logging.info(
            "Uptodown API candidate %s not found; first versions=%s",
            candidate.describe(),
            ",".join(visible),
        )
        return None

    file_id = target.get("fileID") or target.get("fileid")
    if not file_id:
        logging.info(
            "Uptodown API matched candidate but file id missing; keys=%s",
            ",".join(sorted(str(key) for key in target.keys())),
        )
        return None

    response = _api_get(f"/apps/{app_id}/file/{file_id}/downloadUrl?update=0")
    logging.info(
        "Uptodown API download URL status=%s package=%s",
        response.status_code,
        package,
    )
    if response.status_code != 200:
        return None
    payload = response.json()
    logging.info("Uptodown API download URL payload=%s", _payload_shape(payload))
    # The documented downloadUrl contract is {"success": 1, "data": {...}}.
    # If the API explicitly reports failure, do not trust a downloadURL that
    # happens to be present in the payload. An absent success field keeps
    # the historical behaviour for older response shapes.
    if (
        isinstance(payload, dict)
        and "success" in payload
        and payload.get("success") != 1
    ):
        logging.info(
            "Uptodown API download URL reported success=%s",
            payload.get("success"),
        )
        return None
    data = payload.get("data", {}) if isinstance(payload, dict) else {}
    link = data.get("downloadURL") if isinstance(data, dict) else None
    if not link:
        logging.info(
            "Uptodown API download URL missing; data=%s",
            _payload_shape(data),
        )
        return None

    logging.info(
        "✓ Uptodown API resolved %s %s (file %s)",
        package,
        candidate.describe(),
        file_id,
    )
    return str(link)


def _download_url_from_page(page_url: str) -> str | None:
    """Resolve Uptodown's direct file URL from a concrete download page."""
    response = utils.cf_aware_get(page_url)
    response.raise_for_status()
    soup = BeautifulSoup(response.content, "html.parser")
    button = soup.find("button", id="detail-download-button")
    if not button:
        return None

    onclick = button.get("onclick", "")
    if onclick and "download-link-deeplink" in onclick and not page_url.endswith("-x"):
        response = utils.cf_aware_get(page_url + "-x")
        response.raise_for_status()
        soup = BeautifulSoup(response.content, "html.parser")
        button = soup.find("button", id="detail-download-button")

    if button and "data-url" in button.attrs:
        return f"https://dw.uptodown.com/dwn/{button['data-url']}"
    return None


def _download_page_matches_candidate(
    page_url: str, candidate: VersionCandidate
) -> bool:
    """Check the current download page's primary metadata for a release."""
    response = utils.cf_aware_get(page_url)
    if response.status_code != 200:
        return False
    soup = BeautifulSoup(response.content, "html.parser")
    primary_texts: list[str] = []
    if soup.title and soup.title.string:
        primary_texts.append(soup.title.string.strip())
    for attrs in (
        {"property": "og:title"},
        {"name": "twitter:title"},
    ):
        meta = soup.find("meta", attrs=attrs)
        if meta and meta.get("content"):
            primary_texts.append(str(meta["content"]).strip())
    heading = soup.find("h1", id="detail-app-name")
    if heading:
        primary_texts.append(heading.get_text(" ", strip=True))

    # The current release is exposed in the download header as div.version.
    # Do not scan the whole page because it also contains older-version history.
    current_version = soup.select_one("div.version")
    if current_version:
        primary_texts.append(current_version.get_text(" ", strip=True))

    aliases = candidate.aliases("uptodown")
    return any(alias and alias in text for alias in aliases for text in primary_texts)


def _historical_download_link_from_versions_page(
    soup: BeautifulSoup, versions_url: str, candidate: VersionCandidate
) -> str | None:
    """Resolve an older release from Uptodown's current public HTML.

    Uptodown now includes a per-release download path in the rendered version
    cards. Prefer that public contract over the legacy /apps/<code>/versions/N
    endpoint, which can return HTTP 410. The downloaded APK is still subjected
    to the normal package/version manifest verification by the caller.
    """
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
            values = [getter("data-url"), getter("href")]
            for value in values:
                if not value:
                    continue
                value = str(value).strip()
                if "download" not in value:
                    continue
                page_url = urljoin(versions_url, value)
                try:
                    direct = _download_url_from_page(page_url)
                except Exception as error:
                    logging.info(
                        "Uptodown historical page %s failed: %s",
                        page_url,
                        utils.safe_text_for_log(error),
                    )
                    continue
                if direct:
                    logging.info(
                        "✓ Resolved historical Uptodown release %s from public versions page",
                        candidate.describe(),
                    )
                    return direct
    return None


def get_latest_version(app_name: str, config: dict) -> str:
    # RC-B B-07: the registered Uptodown provider is uptodown_exact; this
    # legacy public interface (with get_download_link /
    # get_download_link_for_candidate below) has no production caller —
    # only this module's private eAPI helpers are used. Fixes belong in
    # uptodown_exact; do not wire this surface back up without removing
    # the duplication.
    possible_names = generate_possible_uptodown_names(config)
    logging.info(f"Trying {len(possible_names)} possible Uptodown names for {app_name}")

    for uptodown_name in possible_names:
        url = f"https://{uptodown_name}.en.uptodown.com/android/versions"
        try:
            response = utils.cf_aware_get(url)
            if response.status_code == 200:
                logging.info(f"✓ Found: {response.url}")
                soup = BeautifulSoup(response.content, "html.parser")
                version_spans = soup.select('#versions-items-list .version')
                versions = [
                    candidate
                    for span in version_spans
                    if span.text.strip()
                    for candidate in [parse_candidate(span.text.strip())]
                    if candidate is not None
                ]

                if versions:
                    highest = max(
                        versions,
                        key=lambda candidate: _natural_version_key(candidate.name),
                    )
                    logging.info(f"Found version {highest.describe()} for {app_name}")
                    return highest.name
            elif response.status_code == 404:
                logging.debug(f"✗ Not found: {url}")
                continue
            elif response.status_code == 410:
                logging.debug(f"✗ Gone (410): {url}")
                continue
            else:
                response.raise_for_status()
        except Exception as e:
            logging.info(f"Failed for {url}: {utils.safe_text_for_log(e)}")
            continue

    logging.error(f"Could not find Uptodown page for {app_name}")
    return None


def get_download_link(
    version: str,
    app_name: str,
    config: dict,
    *,
    candidate: VersionCandidate | None = None,
) -> str:
    requested = candidate or VersionCandidate(name=version)
    package = str(config.get("package", ""))

    try:
        api_link = _api_download_link_for_candidate(package, requested)
        if api_link:
            return api_link
    except Exception as error:
        logging.info(
            "Uptodown API lookup failed for %s %s; falling back to public pages: %s",
            app_name,
            requested.describe(),
            utils.safe_text_for_log(error),
        )

    possible_names = generate_possible_uptodown_names(config)
    logging.info(f"Searching {len(possible_names)} possible Uptodown names for {app_name} v{version}")

    for uptodown_name in possible_names:
        base_url = f"https://{uptodown_name}.en.uptodown.com/android"
        try:
            download_page = f"{base_url}/download"
            if _download_page_matches_candidate(download_page, requested):
                current_link = _download_url_from_page(download_page)
                if current_link:
                    logging.info(
                        "✓ Resolved current Uptodown release %s for %s",
                        requested.describe(),
                        app_name,
                    )
                    return current_link

            versions_url = f"{base_url}/versions"
            response = utils.cf_aware_get(versions_url)
            if response.status_code != 200:
                continue

            soup = BeautifulSoup(response.content, "html.parser")
            version_spans = soup.select('#versions-items-list .version')
            visible_versions = [span.text.strip() for span in version_spans if span.text.strip()]

            if visible_versions:
                current = parse_candidate(visible_versions[0])
                if current and requested.matches(current.name, current.code):
                    current_link = _download_url_from_page(download_page)
                    if current_link:
                        logging.info(
                            "✓ Resolved current Uptodown release %s for %s",
                            requested.describe(),
                            app_name,
                        )
                        return current_link

            historical_link = _historical_download_link_from_versions_page(
                soup, versions_url, requested
            )
            if historical_link:
                return historical_link

            app_heading = soup.find('h1', id='detail-app-name')
            if not app_heading or 'data-code' not in app_heading.attrs:
                continue
            data_code = app_heading['data-code']

            page = 1
            max_pages = 50
            while page <= max_pages:
                response = utils.cf_aware_get(f"{base_url}/apps/{data_code}/versions/{page}")
                response.raise_for_status()
                version_data = response.json().get('data', [])

                if not version_data:
                    break

                for entry in version_data:
                    if (
                        _entry_matches_candidate(entry, candidate)
                        if candidate is not None
                        else _entry_matches(entry, version)
                    ):
                        version_url_parts = entry["versionURL"]
                        version_url = f"{version_url_parts['url']}/{version_url_parts['extraURL']}/{version_url_parts['versionID']}"
                        download_url = _download_url_from_page(version_url)
                        if download_url:
                            return download_url

                if all(
                    _natural_version_key(
                        (_entry_candidate(entry) or VersionCandidate(
                            name=str(entry.get("version", "0"))
                        )).name
                    )
                    < _natural_version_key(version)
                    for entry in version_data
                ):
                    break
                page += 1
        except Exception as e:
            logging.info(f"Pattern {uptodown_name} failed: {utils.safe_text_for_log(e)}")
            continue

    logging.error(f"Version {version} not found for {app_name}")
    return None


def get_download_link_for_candidate(
    candidate: VersionCandidate, app_name: str, config: dict
) -> str | None:
    errors: list[str] = []
    for alias in candidate.aliases("uptodown"):
        try:
            link = get_download_link(alias, app_name, config, candidate=candidate)
            if link:
                return link
        except Exception as error:
            errors.append(f"{alias}: {type(error).__name__}: {error}")
    if errors:
        raise ValueError("; ".join(errors))
    return None


def generate_possible_uptodown_names(config: dict) -> list:
    """Generate deterministic, de-duplicated URL slugs in priority order."""
    app_name = config.get("name", "")
    package = config.get("package", "")
    possible_names: list[str] = []
    seen: set[str] = set()

    def add(candidate: str) -> None:
        candidate = (candidate or "").lower()
        if len(candidate) > 1 and candidate not in seen:
            possible_names.append(candidate)
            seen.add(candidate)

    add(app_name)
    add(app_name.replace("-", ""))
    add(app_name.replace("-plus", "plus"))
    add(app_name.replace("-", "_"))

    package_dash = package.replace(".", "-")
    add(package_dash)

    if package.startswith("com."):
        add(package_dash.replace("com-", ""))
        parts = package.split(".")
        if len(parts) >= 2:
            add(f"com-{parts[1]}")
            add(f"com-{parts[1]}-{parts[-1]}")
            add(parts[1])
            add(parts[-1])
            if len(parts) >= 3:
                add(f"com-{parts[1]}{parts[2]}")
                add(f"com-{parts[1]}{parts[2]}-mea")
                add(f"com-{'-'.join(parts[1:])}")

    suffixes = [
        "",
        "-android",
        "-mobile",
        "-mea",
        "-plus",
        "-pro",
        "-lite",
        "-hd",
        "-apk",
        "-go",
    ]
    for suffix in suffixes:
        add(app_name + suffix)
        add(package_dash + suffix)

    parts = package.split(".")
    if len(parts) >= 2:
        company = parts[1]
        app_basename = parts[-1]
        add(f"{company}-{app_basename}")
        add(f"{company}-{app_name}")
        if "adobe" in package.lower():
            add(f"adobe-{app_basename}")
            add(f"adobe-{app_basename}-mobile")

    for word in ["plus", "pro", "lite", "free", "paid", "mod"]:
        if word in app_name:
            clean = app_name.replace(f"-{word}", "").replace(word, "")
            add(clean)
            add(f"{clean}-{word}")

    return possible_names
