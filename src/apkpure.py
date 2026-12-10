import logging
import re
from urllib.parse import urlencode, urlparse

from src import play_version_resolver, utils
from src.versioning import (
    VersionCandidate,
    discovered_version_code,
    remember_version_code,
)
from bs4 import BeautifulSoup

SITE_BASE_URL = "https://apkpure.com"
DOWNLOAD_BASE_URL = "https://d.apkpure.net/b"
HISTORY_API_URL = "https://tapi.pureapk.com/v3/get_app_his_version"
DETAIL_API_URL = "https://tapi.pureapk.com/v3/get_app_detail"
# The APKPure app's "old versions" CMS page (the same endpoint apkeep uses).
# Unlike the history API, which is capped at the newest ~20 releases, this
# protobuf payload lists the deep archive, so it complements the history API
# for older patch targets. Its asset URLs encode package, versionName and
# versionCode, which is all identity resolution needs; the URLs themselves
# are signed and short-lived and are never used for downloading here.
CMS_VERSION_URL = "https://api.pureapk.com/m/v3/cms/app_version"
CMS_HEADERS = {
    "x-sv": "29",
    "x-abis": "arm64-v8a,armeabi-v7a,armeabi",
    "x-gp": "1",
}
_ASSET_HOST_SUFFIXES = ("apkpure.com", "apkpure.net", "winudf.com")

# curl-cffi supplies a User-Agent matching its TLS browser impersonation.
# Overriding it with an old Chrome version creates a detectable mismatch and
# can itself trigger APKPure's anti-bot 403 response.
HEADERS = {
    'Accept-Language': 'en-US,en;q=0.9',
    'Referer': f'{SITE_BASE_URL}/'
}
# Keep the history API request separate from APKPure's website headers. Public
# clients such as Obtainium use only these API-specific headers; adding a web
# Referer can put the request on a different edge path even when HTTP is 200.
HISTORY_HEADERS = {
    "Ual-Access-Businessid": "projecta",
    "Ual-Access-ProjectA": '{"device_info":{"os_ver":"35"}}',
}

# APKPureのリクエストタイムアウト（秒）
# デフォルト無制限だと30秒以上かかる場合があるため短縮
TIMEOUT = 15


def _history_rows_from_payload(payload: object) -> list[dict]:
    """Extract version rows from known APKPure history response envelopes.

    APKPure's public client response is normally ``{"version_list": [...]}``.
    Edge/API gateways have also wrapped successful payloads below one dict
    (for example ``data`` or ``result``). Accept only a list explicitly named
    ``version_list`` and only dictionaries that carry the two Android release
    identity fields we need. This stays generic without recursively pairing
    unrelated values from a large response.
    """
    if not isinstance(payload, dict):
        return []

    containers: list[dict] = [payload]
    for key in ("data", "result"):
        value = payload.get(key)
        if isinstance(value, dict):
            containers.append(value)

    for container in containers:
        rows = container.get("version_list")
        if not isinstance(rows, list):
            continue
        valid = [
            row
            for row in rows
            if isinstance(row, dict)
            and "version_name" in row
            and "version_code" in row
        ]
        if valid:
            return valid
    return []


def _history_payload_shape(payload: object) -> str:
    """Describe response structure without logging release data or URLs."""
    if not isinstance(payload, dict):
        return type(payload).__name__
    top = sorted(str(key) for key in payload.keys())[:20]
    nested: list[str] = []
    for key in ("data", "result"):
        value = payload.get(key)
        if isinstance(value, dict):
            nested.append(f"{key}={sorted(str(k) for k in value.keys())[:20]}")
    version_list = payload.get("version_list")
    count = len(version_list) if isinstance(version_list, list) else None
    details = [f"keys={top}"]
    if count is not None:
        details.append(f"version_list_count={count}")
    details.extend(nested)
    return " ".join(details)


def _history_entries(package: str) -> list[dict]:
    """Return APKPure's package-addressed historical release metadata.

    The public history API exposes Android ``version_name`` and ``version_code``
    separately. It is used only as release identity metadata; APK bytes still
    come from authenticated Google Play whenever Play is enabled.
    """
    response = utils.cf_aware_get(
        f"{HISTORY_API_URL}?{urlencode({'package_name': package, 'hl': 'en'})}",
        headers=HISTORY_HEADERS,
        timeout=TIMEOUT,
        retries=2,
    )
    logging.info(
        "APKPure history metadata status=%s package=%s",
        response.status_code,
        package,
    )
    if response.status_code != 200:
        return []
    try:
        payload = response.json()
    except Exception as error:
        logging.info("APKPure history metadata parse failed for %s: %s", package, error)
        return []

    rows = _history_rows_from_payload(payload)
    if not rows:
        logging.info(
            "APKPure history metadata had no usable version rows for %s: %s",
            package,
            _history_payload_shape(payload),
        )
    else:
        logging.info(
            "APKPure history metadata found %d release row(s) for %s",
            len(rows),
            package,
        )
    return rows


def _history_identity(row: dict, package: str) -> VersionCandidate | None:
    returned_package = str(row.get("package_name") or package).strip()
    if returned_package != package:
        return None
    name = str(row.get("version_name") or "").strip()
    code = str(row.get("version_code") or "").strip()
    if not name or not code.isdigit():
        return None
    try:
        return VersionCandidate(name=name, code=code)
    except ValueError:
        return None


def _detail_identity(package: str) -> VersionCandidate | None:
    """Return the current release identity from APKPure's detail API.

    The detail endpoint is a separate, much smaller response than the history
    list, so it can still answer when the history endpoint fails, and it is
    authoritative for the latest release even before the history list picks
    that release up.
    """
    try:
        response = utils.cf_aware_get(
            f"{DETAIL_API_URL}?{urlencode({'package_name': package, 'hl': 'en'})}",
            headers=HISTORY_HEADERS,
            timeout=TIMEOUT,
            retries=2,
        )
        if response.status_code != 200:
            return None
        payload = response.json()
    except Exception as error:
        logging.info("APKPure detail metadata lookup failed for %s: %s", package, error)
        return None
    detail = payload.get("app_detail") if isinstance(payload, dict) else None
    if not isinstance(detail, dict):
        detail = payload if isinstance(payload, dict) else {}
    identity = _history_identity(detail, package)
    if identity is not None:
        remember_version_code(package, identity.name, identity.code or "")
    return identity


def _latest_history_identity(package: str) -> VersionCandidate | None:
    """Return the newest exact Android identity exposed by APKPure's API."""
    identities = [
        identity
        for row in _history_entries(package)
        if (identity := _history_identity(row, package)) is not None
    ]
    if not identities:
        return _detail_identity(package)

    # Android requires monotonically increasing versionCode values for app
    # updates.  Selecting the largest code avoids depending on API row order,
    # which can contain duplicate assets for one release.
    latest = max(identities, key=lambda identity: int(identity.code or "-1"))
    remember_version_code(package, latest.name, latest.code or "")
    return latest


def _safe_history_asset_url(value: object) -> str | None:
    """Accept only HTTPS download URLs owned by APKPure's asset network."""
    if not isinstance(value, str) or not value.strip():
        return None
    url = value.strip()
    try:
        parsed = urlparse(url)
        port = parsed.port
    except ValueError:
        return None
    hostname = (parsed.hostname or "").casefold().rstrip(".")
    trusted = any(
        hostname == suffix or hostname.endswith(f".{suffix}")
        for suffix in _ASSET_HOST_SUFFIXES
    )
    if (
        parsed.scheme != "https"
        or not trusted
        or parsed.username is not None
        or parsed.password is not None
        or port not in (None, 443)
        or parsed.fragment
    ):
        return None
    return url


class AbiVariantUnavailableError(Exception):
    """APKPure metadata proves no suitable-ABI asset exists for a release.

    Raised instead of returning a download URL when every history row for
    the requested release carries a ``native_code`` list that excludes the
    required ABI: downloading that asset would only waste bandwidth on a
    file the post-download ABI gate is guaranteed to reject.
    """


def _row_abis(row: dict) -> list[str]:
    """Return the casefolded ABI list a history row declares (may be empty)."""
    native_code = row.get("native_code")
    if not isinstance(native_code, list):
        return []
    return [str(abi).casefold() for abi in native_code]


def _row_supports_arch(row: dict, arch: str) -> bool:
    """Return whether a history row can serve ``arch``.

    Rows without ABI metadata are treated as supporting it: the pre-check
    must only fire on positive evidence of an ABI mismatch, never on
    missing metadata.
    """
    abis = _row_abis(row)
    return not abis or arch in abis


def _effective_required_arch(
    config: dict, required_arch: str | None
) -> str:
    """Resolve the ABI the history pre-check must judge rows against.

    The caller's effective target wins (``download_platform`` computes
    it as ``arch or config['arch']`` and passes it in); then the
    config's own ``arch`` (injected by download_platform when the
    caller supplied one); then the codebase-wide arm64 default.
    """
    for value in (required_arch, config.get("arch")):
        if value and str(value).strip():
            return str(value).strip().casefold()
    return "arm64-v8a"


def _history_download_for_candidate(
    candidate: VersionCandidate,
    app_name: str,
    config: dict,
    required_arch: str | None = None,
) -> str | None:
    """Resolve one exact release through APKPure's package-addressed API."""
    package = config["package"]
    try:
        rows = _history_entries(package)
    except Exception as error:
        logging.info(
            "APKPure history download lookup failed for %s %s: %s",
            app_name,
            candidate.describe(),
            error,
        )
        return None

    matching: list[tuple[dict, VersionCandidate]] = []
    for row in rows:
        identity = _history_identity(row, package)
        if identity is None or not candidate.matches(identity.name, identity.code):
            continue
        matching.append((row, identity))
    if not matching:
        # Name-only ABI evidence. Exact matching also compares the
        # versionCode, so a release APKPure records under a different
        # code drops out above and the caller falls through to the
        # direct/HTML routes -- which serve the same asset pool with no
        # ABI evidence at all. When rows for this release *name* exist
        # and every one carrying ABI metadata excludes the required
        # ABI, refuse here instead of downloading a bundle the
        # post-download gate is guaranteed to reject.
        required_arch_pre = _effective_required_arch(config, required_arch)
        if required_arch_pre not in ("", "universal"):
            evidenced = [
                row
                for row in rows
                if (identity := _history_identity(row, package)) is not None
                and identity.name.casefold() == candidate.name.casefold()
                and _row_abis(row)
            ]
            if evidenced and not any(
                _row_supports_arch(row, required_arch_pre) for row in evidenced
            ):
                available = sorted(
                    {abi for row in evidenced for abi in _row_abis(row)}
                )
                raise AbiVariantUnavailableError(
                    f"APKPure has no {required_arch_pre} variant of "
                    f"{candidate.describe()} for {app_name}; release rows "
                    f"provide: {', '.join(available) or 'unknown ABI'}"
                )
    # Fail fast on a proven ABI mismatch. Per-ABI variants of one release
    # share name and versionCode, and the history row's ``native_code`` is
    # authoritative metadata fetched before any bytes move. When every
    # matching row excludes the required ABI (live example: Discord
    # 351.11 exists on APKPure only as an armeabi-v7a XAPK), returning a
    # URL would download the whole bundle just for the ABI gate to
    # reject it. ``config['arch']`` is injected by download_platform;
    # direct callers fall back to the arm64 default used across the
    # codebase. Raises instead of returning None so the caller can skip
    # the remaining APKPure routes, which serve the same asset pool.
    required_arch = _effective_required_arch(config, required_arch)
    if matching and required_arch not in ("", "universal"):
        supported = [
            (row, identity)
            for row, identity in matching
            if _row_supports_arch(row, required_arch)
        ]
        if not supported:
            available = sorted(
                {abi for row, _identity in matching for abi in _row_abis(row)}
            )
            raise AbiVariantUnavailableError(
                f"APKPure has no {required_arch} variant of "
                f"{candidate.describe()} for {app_name}; matching release "
                f"row(s) provide: {', '.join(available) or 'unknown ABI'}"
            )
        matching = supported
    # Per-ABI variants of one release share the same name and versionCode and
    # differ only in ``native_code``, and their row order is not stable (live
    # poweramp data lists the armeabi-v7a XAPK first for some builds and the
    # arm64-v8a XAPK first for others). Downloads target arm64 devices, so
    # prefer the arm64 row, mirroring the resolver's ``_select_identity``;
    # otherwise the first row's wrong-ABI bundle is downloaded and rejected
    # by the post-download ABI gate without ever trying the arm64 row.
    matching.sort(key=lambda item: not _row_is_arm64(item[0]))

    for row, identity in matching:
        asset = row.get("asset")
        if not isinstance(asset, dict):
            continue
        values = [asset.get("url"), asset.get("url_seed")]
        urls = asset.get("urls")
        if isinstance(urls, list):
            values.extend(urls)
        for value in values:
            url = _safe_history_asset_url(value)
            if not url:
                continue
            remember_version_code(package, identity.name, identity.code or "")
            logging.info(
                "APKPure history API matched %s for %s",
                identity.describe(),
                app_name,
            )
            return url
    return None


_CMS_ASSET_URL_RE = re.compile(
    rb"https://download\.pureapk\.com/b/(?:APK|XAPK)/[\x21-\x7e]+"
)
_CMS_PATH_IDENTITY_RE = re.compile(r"^(.+)_(\d+)_([0-9a-fA-F]+)$")
_CMS_FILENAME_VERSION_RE = re.compile(
    r"_v?(\d[^_]*)_apkpure\.com\.(?:x?apk)$", re.IGNORECASE
)


def _b64_decode_text(value: str) -> str | None:
    import base64

    try:
        padded = value + "=" * (-len(value) % 4)
        return base64.urlsafe_b64decode(padded).decode("utf-8", errors="strict")
    except Exception:
        return None


def _cms_pair_from_url(url: str, package: str) -> VersionCandidate | None:
    """Extract one release identity from a CMS asset URL.

    The path segment base64-decodes to ``{package}_{versionCode}_{hash}``
    and the ``_fn`` query value base64-decodes to the display filename
    ``{title}_v{versionName}_apkpure.com.xapk``. Both halves come from the
    same asset record, and the package/code are strictly validated, so a
    garbled or foreign URL can never fabricate an identity.
    """
    path = url.split("/b/", 1)[-1].split("/", 1)[-1].split("?", 1)[0]
    decoded_path = _b64_decode_text(path)
    if decoded_path is None:
        return None
    path_match = _CMS_PATH_IDENTITY_RE.match(decoded_path)
    if path_match is None or path_match.group(1) != package:
        return None
    code = path_match.group(2)

    filename = None
    for field in url.partition("?")[2].split("&"):
        key, _, value = field.partition("=")
        if key == "_fn":
            from urllib.parse import unquote

            filename = _b64_decode_text(unquote(value))
            break
    if not filename:
        return None
    name_match = _CMS_FILENAME_VERSION_RE.search(filename)
    if name_match is None:
        return None
    try:
        return VersionCandidate(name=name_match.group(1), code=code)
    except ValueError:
        return None


def _cms_history_entries(package: str) -> list[dict]:
    """Return deep-archive release rows from APKPure's CMS version page.

    The history API is capped at the newest ~20 releases, which drops older
    patch targets for frequently updated apps. The CMS payload reaches much
    further back, so it is consulted for candidates the history API missed.
    Rows are shaped like history API rows so the same identity matching
    applies.
    """
    try:
        response = utils.cf_aware_get(
            f"{CMS_VERSION_URL}?{urlencode({'hl': 'en-US', 'package_name': package})}",
            headers=CMS_HEADERS,
            timeout=TIMEOUT,
            retries=2,
        )
    except Exception as error:
        logging.info("APKPure CMS archive lookup failed for %s: %s", package, error)
        return []
    if response.status_code != 200:
        logging.info(
            "APKPure CMS archive status=%s package=%s",
            response.status_code,
            package,
        )
        return []

    rows: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for match in _CMS_ASSET_URL_RE.finditer(response.content or b""):
        identity = _cms_pair_from_url(match.group(0).decode("ascii"), package)
        if identity is None:
            continue
        key = (identity.name, identity.code or "")
        if key in seen:
            continue
        seen.add(key)
        rows.append(
            {
                "package_name": package,
                "version_name": identity.name,
                "version_code": identity.code,
            }
        )
    logging.info(
        "APKPure CMS archive found %d release row(s) for %s", len(rows), package
    )
    return rows


def _row_is_arm64(row: dict) -> bool:
    """Return whether one history row is the arm64-v8a build."""
    native_code = row.get("native_code")
    return isinstance(native_code, list) and any(
        str(abi).casefold() == "arm64-v8a" for abi in native_code
    )


def _rows_with_arch(
    rows: list[dict], package: str
) -> list[tuple[VersionCandidate, bool]]:
    """Pair each usable row identity with whether it is the arm64 build."""
    options: list[tuple[VersionCandidate, bool]] = []
    for row in rows:
        identity = _history_identity(row, package)
        if identity is None:
            continue
        options.append((identity, _row_is_arm64(row)))
    return options


def _select_identity(
    requested: VersionCandidate,
    options: list[tuple[VersionCandidate, bool]],
) -> VersionCandidate | None:
    """Pick the best matching identity for one candidate.

    When a release name maps to several versionCodes (per-ABI variants), the
    arm64 build is preferred because downloads target arm64 devices; among
    equals the largest code wins, mirroring the monotonic-versionCode
    rationale in ``_latest_history_identity``. The downloaded manifest is
    still validated afterwards, so a wrong pick cannot slip through.
    """
    matches = [
        (identity, is_arm64)
        for identity, is_arm64 in options
        if requested.matches(identity.name, identity.code)
    ]
    if not matches:
        return None
    if requested.code is not None and requested.raw is None:
        # matches() already enforced the exact configured code.
        return matches[0][0]
    arm64 = [identity for identity, is_arm64 in matches if is_arm64]
    pool = arm64 or [identity for identity, _ in matches]
    return max(pool, key=lambda identity: int(identity.code or "-1"))


def resolve_candidate_identities(
    package: str,
    candidates: list[VersionCandidate],
) -> list[VersionCandidate]:
    """Enrich exact patch versionNames with APKPure Android versionCodes.

    Sources are consulted lazily, cheapest and most current first, until
    every candidate is resolved: the history API (newest ~20 releases), the
    CMS deep archive (older releases), and finally the detail API (latest
    release only). A failing source never blocks the remaining ones.
    """
    if not candidates:
        return []

    resolved = list(candidates)
    pending = set(range(len(candidates)))

    def apply(options: list[tuple[VersionCandidate, bool]], source: str) -> None:
        for index in sorted(pending):
            requested = candidates[index]
            if source == "CMS archive" and requested.code is None:
                # CMS rows carry no ABI metadata, so several codes for one
                # release name cannot be told apart here (per-ABI or
                # phone vs TV builds). Giving up left the candidate
                # code-less, which disabled the exact-versionCode Google
                # Play route entirely (threads 434.0.0.41.74, 2026-12-11).
                # Instead resolve the smallest code as primary and carry
                # the rest as alternate_codes: the Play exact route tries
                # each sibling in ascending order and validates the
                # downloaded APK against that code and the target arch,
                # so a wrong-ABI sibling is rejected, never accepted.
                cms_codes = sorted(
                    {
                        identity.code
                        for identity, _is_arm64 in options
                        if identity.code
                        and requested.matches(identity.name, identity.code)
                    },
                    key=int,
                )
                if len(cms_codes) > 1:
                    resolved[index] = VersionCandidate(
                        name=requested.name,
                        code=cms_codes[0],
                        raw=requested.raw,
                        alternate_codes=tuple(cms_codes[1:]),
                    )
                    remember_version_code(package, requested.name, cms_codes[0])
                    logging.info(
                        "APKPure CMS archive lists %d versionCodes for %s "
                        "(no ABI metadata); trying %s first, alternates %s",
                        len(cms_codes),
                        requested.describe(),
                        cms_codes[0],
                        ", ".join(cms_codes[1:]),
                    )
                    pending.discard(index)
                    continue
            identity = _select_identity(requested, options)
            if identity is None:
                continue
            resolved[index] = VersionCandidate(
                name=identity.name,
                code=identity.code,
                raw=requested.raw,
            )
            remember_version_code(package, identity.name, identity.code or "")
            logging.info(
                "✓ APKPure resolved patch-required Android identity %s -> %s via %s",
                requested.describe(),
                resolved[index].describe(),
                source,
            )
            pending.discard(index)

    try:
        rows = _history_entries(package)
    except Exception as error:
        logging.info("APKPure history identity lookup failed for %s: %s", package, error)
        rows = []
    if rows:
        apply(_rows_with_arch(rows, package), "history API")
    if pending:
        cms_rows = _cms_history_entries(package)
        if cms_rows:
            apply(_rows_with_arch(cms_rows, package), "CMS archive")
    if pending:
        detail = _detail_identity(package)
        if detail is not None:
            apply([(detail, False)], "detail API")
    return resolved


def _resolve_apkpure_slug(app_name: str, config: dict) -> str | None:
    """
    config['name'] のスラッグで 410 Gone が返った場合、パッケージIDを使って
    APKPure の検索APIからスラッグを再解決する。
    成功時は正しいスラッグ文字列を返す。失敗時は None を返す。
    """
    package = config.get('package', '')
    if not package:
        return None

    search_url = f"{SITE_BASE_URL}/search?q={package}"
    try:
        resp = utils.cf_aware_get(search_url, headers=HEADERS, timeout=TIMEOUT)
        if resp.status_code != 200:
            logging.debug(f"APKPure slug search returned {resp.status_code} for {app_name}")
            return None
        soup = BeautifulSoup(resp.content, "html.parser")
        for a in soup.find_all('a', href=True):
            href = a['href']
            parts = href.strip('/').split('/')
            if len(parts) == 2 and parts[1] == package:
                slug = parts[0]
                logging.info(f"Resolved APKPure slug for {app_name}: {slug}")
                return slug
    except Exception as e:
        logging.info(f"APKPure slug resolution failed for {app_name}: {e}")
    return None


def _direct_endpoint(
    package: str,
    archive_type: str = "APK",
    **query: str,
) -> str:
    return f"{DOWNLOAD_BASE_URL}/{archive_type}/{package}?{urlencode(query)}"


def _probe_direct_endpoint(url: str) -> str:
    """Resolve a direct APK endpoint and return its filename using four bytes."""
    response = utils.cf_aware_get(
        url,
        headers={**HEADERS, "Range": "bytes=0-3"},
        timeout=30,
        retries=2,
    )
    try:
        response.raise_for_status()
        # RC-A A4-03: the probe is only cheap and meaningful if the CDN
        # honored the Range request. A 200 means the whole APK is being
        # delivered (and buffered) — refuse it instead of pretending this
        # was a four-byte probe.
        if response.status_code != 206:
            raise ValueError(
                "APKPure direct endpoint ignored the Range probe "
                f"(HTTP {response.status_code}, expected 206)"
            )
        content_type = response.headers.get("content-type", "").casefold()
        if "html" in content_type or response.content[:2] != b"PK":
            raise ValueError("APKPure direct endpoint did not return an APK archive")
        filename = utils.extract_filename(response).replace("+", " ")
        if "_APKPure." not in filename:
            # Without Content-Disposition the filename falls back to the
            # URL tail (the package id), from which no version can ever be
            # extracted — surface that instead of returning a useless name.
            raise ValueError(
                f"APKPure direct endpoint returned no usable filename: {filename!r}"
            )
        return filename
    finally:
        response.close()


def _latest_direct_version(package: str) -> str | None:
    errors: list[str] = []
    for archive_type in ("APK", "XAPK"):
        try:
            filename = _probe_direct_endpoint(
                _direct_endpoint(package, archive_type, version="latest")
            )
            match = re.search(
                r"_([0-9][^_]+)_APKPure\.(?:apk|xapk)$",
                filename,
                flags=re.IGNORECASE,
            )
            if match:
                return match.group(1).strip()
        except Exception as error:
            errors.append(f"{archive_type}: {error}")
    # RC-A A4-03: this failure used to be debug-only, so a broken probe
    # silently degraded every lookup to the next fallback.
    logging.warning(
        "APKPure direct latest probe failed for %s: %s",
        package,
        "; ".join(errors),
    )
    return None


def get_latest_version(app_name: str, config: dict) -> str | None:
    try:
        history_identity = _latest_history_identity(config["package"])
    except Exception as error:
        logging.info(
            "APKPure history latest-version lookup failed for %s: %s",
            app_name,
            error,
        )
        history_identity = None
    if history_identity:
        logging.info(
            "APKPure history API reports %s for %s",
            history_identity.describe(),
            app_name,
        )
        return history_identity.name

    direct_version = _latest_direct_version(config["package"])
    if direct_version:
        logging.info(
            "APKPure direct endpoint reports %s for %s",
            direct_version,
            app_name,
        )
        return direct_version

    url = f"{SITE_BASE_URL}/{config['name']}/{config['package']}/versions"

    try:
        response = utils.cf_aware_get(url, headers=HEADERS, timeout=TIMEOUT)

        if response.status_code == 410:
            logging.warning(
                f"APKPure returned 410 for {app_name} (slug: {config['name']}). "
                "Attempting slug re-resolution via package ID."
            )
            new_slug = _resolve_apkpure_slug(app_name, config)
            if new_slug:
                url = f"{SITE_BASE_URL}/{new_slug}/{config['package']}/versions"
                response = utils.cf_aware_get(url, headers=HEADERS, timeout=TIMEOUT)
            else:
                logging.warning(f"Could not resolve new APKPure slug for {app_name}. "
                                "Update apps/apkpure/{app_name}.json with the correct name.")
                return None

        response.raise_for_status()

        content_size = len(response.content)
        logging.info(f"URL:{response.url} [{content_size}/{content_size}] -> \"-\" [1]")

        soup = BeautifulSoup(response.content, "html.parser")
        version_info = soup.find('div', class_='ver-top-down')

        if version_info and 'data-dt-version' in version_info.attrs:
            return version_info['data-dt-version']

    except Exception as e:
        logging.error(f"Failed to fetch latest version for {app_name}: {e}")

    return None


def _direct_download_for_candidate(
    candidate: VersionCandidate, app_name: str, config: dict
) -> str | None:
    package = config["package"]
    query = (
        {"versionCode": candidate.code}
        if candidate.code
        else {"version": "latest"}
    )
    errors: list[str] = []
    for archive_type in ("APK", "XAPK"):
        url = _direct_endpoint(package, archive_type, **query)
        try:
            filename = _probe_direct_endpoint(url)
            filename_casefold = filename.casefold()
            aliases_in_filename = any(
                _alias_in_filename(alias, filename_casefold)
                for alias in candidate.aliases("apkpure")
            )
            # APKPure's versionCode endpoint commonly returns a filename that
            # contains only versionName (for example 26.08.01), not the numeric
            # versionCode used in the request. Treat either known alias as the
            # same release here; the downloaded manifest is still validated
            # afterwards against package/version/versionCode, so a mislabeled
            # response cannot pass the final provenance guard.
            if not aliases_in_filename:
                errors.append(f"{archive_type}: incompatible filename {filename}")
                continue
            logging.info(
                "APKPure direct %s matched %s for %s: %s",
                archive_type,
                candidate.describe(),
                app_name,
                filename,
            )
            return url
        except Exception as error:
            errors.append(f"{archive_type}: {error}")
    logging.info(
        "APKPure direct endpoints failed for %s %s: %s",
        app_name,
        candidate.describe(),
        "; ".join(errors),
    )
    return None


def _alias_in_filename(alias: str, filename_casefold: str) -> bool:
    """Token-boundary alias match against a served filename.

    A plain substring test lets the requested ``13.0.1`` match a file for
    ``13.0.10``, or a short versionCode like ``46`` match inside an
    unrelated digit run; the wrong release then passes this check and is
    only caught after a full download. Require the alias to not be
    flanked by a digit or a dot on either side.
    """
    if not alias:
        return False
    pattern = r"(?<![0-9.])" + re.escape(alias.casefold()) + r"(?![0-9.])"
    return re.search(pattern, filename_casefold) is not None


def _filename_matches_candidate(
    filename: str, candidate: VersionCandidate
) -> bool:
    """Return whether a served filename carries the requested release.

    Mirrors the alias check in ``_direct_download_for_candidate``: a known
    alias (versionCode first, then versionName) must appear in the filename.
    """
    filename_casefold = filename.casefold()
    return any(
        _alias_in_filename(alias, filename_casefold)
        for alias in candidate.aliases("apkpure")
    )


def get_download_link_for_candidate(
    candidate: VersionCandidate,
    app_name: str,
    config: dict,
    required_arch: str | None = None,
) -> str | None:
    if not candidate.code:
        code = discovered_version_code(config["package"], candidate.name)
        if code:
            candidate = VersionCandidate(
                name=candidate.name,
                code=code,
                raw=candidate.raw,
            )
            logging.info(
                "APKPure reused versionCode %s discovered by an earlier provider",
                code,
            )
        else:
            # The history endpoint is addressed by versionCode. Resolve it
            # from live provider listings (this module's own history data
            # participates via the identity walk) instead of a hardcoded
            # config pin; on failure the reason is logged and the
            # name-based routes below still run.
            try:
                code = play_version_resolver.resolve_version_code(
                    config["package"],
                    candidate.name,
                    context=f"APKPure history lookup for {app_name}",
                )
            except play_version_resolver.VersionCodeResolutionError as error:
                logging.warning(
                    "APKPure could not resolve a versionCode for %s %s; "
                    "the history route is unavailable: %s",
                    config["package"],
                    candidate.name,
                    error,
                )
            if code:
                candidate = VersionCandidate(
                    name=candidate.name,
                    code=code,
                    raw=candidate.raw,
                )
                logging.info(
                    "APKPure resolved versionCode %s dynamically for %s",
                    code,
                    candidate.name,
                )
    try:
        if required_arch is None:
            history = _history_download_for_candidate(candidate, app_name, config)
        else:
            history = _history_download_for_candidate(
                candidate, app_name, config, required_arch=required_arch
            )
    except AbiVariantUnavailableError as error:
        # The history metadata (and the CMS deep archive, which lists the
        # same assets) proves APKPure carries no suitable-ABI asset for
        # this release. The direct endpoint has no variant parameter and
        # the HTML page serves the same pool, so don't spend a full
        # download on any remaining APKPure route either. Propagate the
        # error instead of collapsing it to a bare "no download link":
        # the downloader records it as this candidate's failure reason,
        # which keeps an ABI-proven rejection distinguishable from a
        # missing release in failure reports.
        logging.info("%s; skipping remaining APKPure routes", error)
        raise
    if history:
        return history
    direct = _direct_download_for_candidate(candidate, app_name, config)
    if direct:
        return direct
    for version in candidate.aliases("apkpure"):
        link = _html_download_link(version, app_name, config, candidate)
        if link:
            return link
    return None


def _html_download_link(
    version: str,
    app_name: str,
    config: dict,
    candidate: VersionCandidate | None = None,
) -> str | None:
    url = (
        f"{SITE_BASE_URL}/{config['name']}/{config['package']}"
        f"/download/{version}"
    )

    try:
        response = utils.cf_aware_get(url, headers=HEADERS, timeout=TIMEOUT)
        response.raise_for_status()

        content_size = len(response.content)
        logging.info(f"URL:{response.url} [{content_size}/{content_size}] -> \"-\" [1]")

        soup = BeautifulSoup(response.content, "html.parser")

        download_link = soup.find('a', id='download_link')
        if download_link:
            href = download_link['href']
            if candidate is not None:
                # APKPure's old-version page can hand back a link that serves
                # a different release (probe #6: the 13.0.1 page served the
                # 11.0.1 file, viber's page served 29.8.1.0). Probe the
                # target with four bytes first, exactly like the direct
                # endpoint path, and reject it before the caller downloads
                # the whole file only for justapk to discard it afterwards.
                # When the filename cannot be determined (probe failure),
                # keep the old behaviour and return the link: the downloaded
                # manifest is still validated afterwards.
                from urllib.parse import urljoin

                target = urljoin(SITE_BASE_URL, href)
                try:
                    filename = _probe_direct_endpoint(target)
                except Exception as error:
                    logging.info(
                        "APKPure HTML link for %s v%s could not be probed "
                        "(%s); returning it unchecked",
                        app_name,
                        version,
                        error,
                    )
                    return href
                if not _filename_matches_candidate(filename, candidate):
                    logging.info(
                        "APKPure HTML link for %s %s serves %s; rejecting "
                        "before download",
                        app_name,
                        candidate.describe(),
                        filename,
                    )
                    return None
            return href

    except Exception as e:
        logging.error(f"Failed to fetch download link for {app_name} v{version}: {e}")

    return None


def get_download_link(
    version: str,
    app_name: str,
    config: dict,
    required_arch: str | None = None,
) -> str | None:
    return get_download_link_for_candidate(
        VersionCandidate(name=version),
        app_name,
        config,
        required_arch=required_arch,
    )
