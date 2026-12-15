"""Resolve Android release identity from an already-known file SHA-256.

VirusTotal's file report exposes manifest-derived package, versionName and
versionCode through its Androguard attributes.  This module never uploads a
file: it only looks up a SHA-256 already published by an exact provider page.
"""

from __future__ import annotations

import logging
import re

from src import utils
from src.versioning import VersionCandidate
from src.virustotal_keys import ApiKeyRing, api_keys_from_env, is_quota_error


_API_BASE = "https://www.virustotal.com/api/v3"
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_MAX_BUNDLED_FILES = 40


# Process-wide ring so a quota-exhausted key stays exhausted
# across lookups; rebuilt when the configured key set changes.
_RING: ApiKeyRing | None = None


def _ring() -> ApiKeyRing:
    global _RING
    keys = api_keys_from_env()
    if _RING is None or list(_RING.keys) != keys:
        _RING = ApiKeyRing(keys)
    return _RING


def _api_get(path: str):
    ring = _ring()
    if not ring:
        return None
    while True:
        used_key = ring.current()
        try:
            response = utils.cf_aware_get(
                f"{_API_BASE}{path}",
                headers={
                    "x-apikey": used_key or "",
                    "Accept": "application/json",
                },
                timeout=30,
                retries=2,
            )
        except Exception as error:
            # cf_aware_get surfaces throttling as RateLimitError;
            # rotate to a spare key when one exists (P-63),
            # otherwise preserve the historical failure.
            if "rate limit" not in str(error).casefold() and (
                "429" not in str(error)
            ):
                raise
            next_key = ring.rotate(used_key)
            if next_key is None:
                raise
            logging.info(
                "VirusTotal quota exhausted on key %s/%s; "
                "switching to key %s",
                ring.position(used_key),
                len(ring),
                ring.position(next_key),
            )
            continue
        if is_quota_error(getattr(response, "status_code", None)):
            next_key = ring.rotate(used_key)
            if next_key is not None:
                logging.info(
                    "VirusTotal quota exhausted on key %s/%s; "
                    "switching to key %s",
                    ring.position(used_key),
                    len(ring),
                    ring.position(next_key),
                )
                continue
        return response


def _objects(payload: object) -> list[dict]:
    if not isinstance(payload, dict):
        return []
    data = payload.get("data")
    if isinstance(data, dict):
        return [data]
    if isinstance(data, list):
        return [item for item in data if isinstance(item, dict)]
    return []


def _androguard_identity(
    file_object: dict,
    expected_package: str,
) -> VersionCandidate | None:
    attributes = file_object.get("attributes", {})
    androguard = attributes.get("androguard", {}) if isinstance(attributes, dict) else {}
    if not isinstance(androguard, dict):
        return None
    package = str(androguard.get("Package") or "").strip()
    name = str(androguard.get("AndroidVersionName") or "").strip()
    code = str(androguard.get("AndroidVersionCode") or "").strip()
    if package != expected_package or not name or not code.isdigit():
        return None
    try:
        return VersionCandidate(name=name, code=code)
    except ValueError:
        return None


def identities_for_sha256(
    sha256: str,
    expected_package: str,
) -> list[VersionCandidate]:
    """Return manifest identities from a VT file or its bundled APKs."""
    digest = str(sha256 or "").strip().casefold()
    if not _SHA256_RE.fullmatch(digest) or not expected_package:
        return []
    if not api_keys_from_env():
        return []

    identities: list[VersionCandidate] = []
    seen: set[tuple[str, str]] = set()

    def add_objects(payload: object) -> None:
        for file_object in _objects(payload):
            identity = _androguard_identity(file_object, expected_package)
            if identity is None:
                continue
            key = (identity.name, identity.code or "")
            if key not in seen:
                identities.append(identity)
                seen.add(key)

    try:
        response = _api_get(f"/files/{digest}")
        if response is None:
            return []
        logging.info(
            "VirusTotal exact-hash metadata status=%s package=%s",
            response.status_code,
            expected_package,
        )
        if response.status_code != 200:
            return []
        add_objects(response.json())

        # XAPK/APKM files are ZIP containers. VirusTotal exposes their member
        # APK objects through this public relationship, including Androguard
        # attributes when those members have already been analysed.
        bundled = _api_get(
            f"/files/{digest}/bundled_files?limit={_MAX_BUNDLED_FILES}"
        )
        if bundled is not None:
            logging.info(
                "VirusTotal bundled-file metadata status=%s package=%s",
                bundled.status_code,
                expected_package,
            )
            if bundled.status_code == 200:
                add_objects(bundled.json())
    except Exception as error:
        logging.info(
            "VirusTotal exact-hash identity lookup failed for %s: %s",
            expected_package,
            type(error).__name__,
        )
        return identities

    return identities
