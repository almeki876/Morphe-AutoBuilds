"""Fail closed unless independent services confirm Japanese outbound traffic.

Probe endpoints are chosen for reliability from shared CI egress IPs:
``speed.cloudflare.com/meta`` answers HTTP 403 to this check and the
free ``ipapi.co`` tier answers HTTP 429 (both observed on every attempt
in the 2026-12-10 run logs, while the Tailscale exit itself was in
Japan), so the probes below use endpoints that respond to plain
unauthenticated requests and are operated independently.
"""

from __future__ import annotations

import json
import logging
import time
from collections.abc import Callable
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


EXPECTED_COUNTRY = "JP"
MIN_CONFIRMATIONS = 2
ATTEMPTS = 4
RETRY_SECONDS = 5
TIMEOUT_SECONDS = 10

# One in-probe retry covers transient rate limiting / gateway errors so
# a single flaky response cannot discard an otherwise healthy probe.
PROBE_ATTEMPTS = 2
_TRANSIENT_STATUSES = frozenset({429, 500, 502, 503, 504})
_MAX_RETRY_DELAY = 10.0
_DEFAULT_RETRY_DELAY = 2.0


def _retry_delay(error: HTTPError) -> float:
    raw = (error.headers.get("Retry-After") if error.headers else None) or ""
    try:
        return min(float(raw), _MAX_RETRY_DELAY)
    except ValueError:
        return _DEFAULT_RETRY_DELAY


def _request(url: str) -> str:
    for attempt in range(PROBE_ATTEMPTS):
        request = Request(
            url,
            headers={
                "User-Agent": "Morphe-AutoBuilds/egress-check",
                "Accept": "*/*",
            },
        )
        try:
            with urlopen(request, timeout=TIMEOUT_SECONDS) as response:
                return response.read().decode("utf-8", errors="replace").strip()
        except HTTPError as error:
            if error.code not in _TRANSIENT_STATUSES or attempt + 1 >= PROBE_ATTEMPTS:
                raise
            time.sleep(_retry_delay(error))
        except URLError:
            if attempt + 1 >= PROBE_ATTEMPTS:
                raise
            time.sleep(_DEFAULT_RETRY_DELAY)
    raise AssertionError("unreachable")


def _cloudflare_country() -> str:
    # www.cloudflare.com/cdn-cgi/trace is served by the same operator as
    # speed.cloudflare.com but does not refuse this client with 403.
    payload = _request("https://www.cloudflare.com/cdn-cgi/trace")
    for line in payload.splitlines():
        if line.startswith("loc="):
            return line[len("loc=") :].strip().upper()
    return ""


def _country_is_country() -> str:
    payload = json.loads(_request("https://api.country.is/"))
    return str(payload.get("country", "")).strip().upper()


def _geojs_country() -> str:
    payload = json.loads(_request("https://get.geojs.io/v1/ip/country.json"))
    return str(payload.get("country", "")).strip().upper()


def _ipsb_country() -> str:
    payload = json.loads(_request("https://api.ip.sb/geoip"))
    return str(payload.get("country_code", "")).strip().upper()


PROBES: tuple[tuple[str, Callable[[], str]], ...] = (
    ("cloudflare", _cloudflare_country),
    ("country.is", _country_is_country),
    ("geojs", _geojs_country),
    ("ip.sb", _ipsb_country),
)


def probe_countries() -> dict[str, str]:
    results: dict[str, str] = {}
    for name, probe in PROBES:
        try:
            country = probe()
        except Exception as error:
            logging.warning("Egress geolocation probe %s failed: %s", name, error)
            continue
        if len(country) == 2 and country.isalpha():
            results[name] = country
        else:
            logging.warning("Egress geolocation probe %s returned invalid data", name)
    return results


def is_verified_japan(results: dict[str, str]) -> bool:
    countries = list(results.values())
    return (
        countries.count(EXPECTED_COUNTRY) >= MIN_CONFIRMATIONS
        and all(country == EXPECTED_COUNTRY for country in countries)
    )


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    for attempt in range(1, ATTEMPTS + 1):
        results = probe_countries()
        logging.info(
            "Egress country check %d/%d: %s",
            attempt,
            ATTEMPTS,
            ", ".join(f"{name}={country}" for name, country in results.items())
            or "no valid responses",
        )
        if is_verified_japan(results):
            logging.info("Japanese egress verified by independent services")
            return 0
        if attempt < ATTEMPTS:
            time.sleep(RETRY_SECONDS)

    logging.error(
        "Japanese egress could not be verified; refusing to expose Google Play "
        "credentials or start APK acquisition"
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
