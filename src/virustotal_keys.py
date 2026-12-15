"""Multiple VirusTotal API keys from one secret (PDCA P-63).

``VIRUSTOTAL_API_KEY`` may hold several keys separated by commas
and/or newlines, and spare keys may live in the separate
``VIRUSTOTAL_API_KEY_2`` / ``VIRUSTOTAL_API_KEY_3`` secrets (the
primary secret's value cannot be read back to append to it); all
configured values are combined, duplicates dropped.  A single key keeps the historical behaviour
exactly.  When VirusTotal answers a quota/rate-limit error
(HTTP 429 / QuotaExceededError) the ring marks that key exhausted
for the rest of the process and hands out the next one, so a
spare key takes over instead of the scan stalling on one key's
daily quota.  Rotation is bounded by the number of keys: once
every key is exhausted callers fail closed exactly as before.

Key values never appear in logs or exceptions from this module;
only 1-based key positions are reported.
"""

from __future__ import annotations

import os
import re
import threading
from collections.abc import Iterable

_SEPARATORS = re.compile(r"[,\s;]+")
_QUOTA_CODES = frozenset(
    {"quotaexceedederror", "toomanyrequests", "toomanyrequestserror"}
)


def parse_api_keys(raw: object) -> list[str]:
    """Split a secret value (or iterable of values) into keys.

    Comma-, newline-, semicolon- and whitespace-separated entries
    are accepted; blanks and duplicates are dropped, order kept.
    """
    if raw is None:
        return []
    values: Iterable[object]
    if isinstance(raw, str):
        values = [raw]
    elif isinstance(raw, Iterable):
        values = raw
    else:
        values = [raw]
    keys: list[str] = []
    seen: set[str] = set()
    for value in values:
        for part in _SEPARATORS.split(str(value or "")):
            key = part.strip()
            if key and key not in seen:
                seen.add(key)
                keys.append(key)
    return keys


ENV_NAMES = (
    "VIRUSTOTAL_API_KEY",
    "VIRUSTOTAL_API_KEY_2",
    "VIRUSTOTAL_API_KEY_3",
)


def api_keys_from_env(name: str = "VIRUSTOTAL_API_KEY") -> list[str]:
    """Keys from ``name`` plus its ``_2``/``_3`` spare-secret siblings."""
    names = ENV_NAMES if name == "VIRUSTOTAL_API_KEY" else (name,)
    return parse_api_keys([os.environ.get(item, "") for item in names])


def is_quota_error(status: object, code: object = "") -> bool:
    """Whether a VT response means this key's quota is exhausted."""
    if status == 429:
        return True
    normalized = re.sub(r"[^a-z]", "", str(code or "").casefold())
    return normalized in _QUOTA_CODES or "quota" in normalized


class ApiKeyRing:
    """Thread-safe rotation over the configured keys.

    ``rotate(failed)`` marks ``failed`` exhausted and returns the
    next usable key, or None when every key is exhausted.  A key
    is never handed out again after exhaustion within the
    process, which bounds total rotation by the key count.
    """

    def __init__(self, keys: object) -> None:
        self._keys = tuple(parse_api_keys(keys))
        self._exhausted: set[str] = set()
        self._index = 0
        self._lock = threading.Lock()

    @property
    def keys(self) -> tuple[str, ...]:
        return self._keys

    def __len__(self) -> int:
        return len(self._keys)

    def __bool__(self) -> bool:
        return bool(self._keys)

    def current(self) -> str | None:
        with self._lock:
            for offset in range(len(self._keys)):
                key = self._keys[(self._index + offset) % len(self._keys)]
                if key not in self._exhausted:
                    return key
            return None

    def position(self, key: str | None) -> int:
        """1-based position of ``key`` for logs (0 when unknown)."""
        try:
            return self._keys.index(key) + 1  # type: ignore[arg-type]
        except ValueError:
            return 0

    def rotate(self, failed: str | None) -> str | None:
        """Mark ``failed`` exhausted; return the next key or None.

        When no other usable key exists the failed key is NOT
        marked exhausted and None is returned: the caller keeps
        the historical single-key behaviour (backoff and retry
        the same key, bounded by its own retry cap) instead of
        sending requests with no key at all.
        """
        with self._lock:
            alternatives = [
                key
                for key in self._keys
                if key != failed and key not in self._exhausted
            ]
            if not alternatives:
                return None
            if failed in self._keys:
                self._exhausted.add(failed)  # type: ignore[arg-type]
            next_key = alternatives[0]
            self._index = self._keys.index(next_key)
            return next_key

    def scrub(self, text: str) -> str:
        """Remove any configured key value from ``text``."""
        result = text
        for key in self._keys:
            if len(key) >= 8:
                result = result.replace(key, "***")
        return result
