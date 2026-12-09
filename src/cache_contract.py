"""Process-wide APK cache contract guard.

The workflow still carries legacy BASE_APK_CACHE_TAG values in older callers.
The cache namespace is part of the input contract, not a user-tunable provider
setting, so a legacy tag must never be allowed to select an incompatible cache.
"""

from __future__ import annotations

import logging
import os

from src import console_output


CACHE_CONTRACT_TAG = "base-apk-cache-v4-ja-jp-px9a-split"


def enforce() -> None:
    """Force the only cache namespace accepted by the current build contract."""
    requested = os.getenv("BASE_APK_CACHE_TAG", "")
    if requested != CACHE_CONTRACT_TAG:
        if requested:
            # Keep the diagnostic visible; silently accepting v2/v3 is exactly
            # what allowed a previously English payload to recur.
            # RC-B B-05: mirror it into the log as well as the console — the
            # override must be visible wherever the run is diagnosed from,
            # not only on stdout.
            message = (
                "⚠️  Ignoring legacy BASE_APK_CACHE_TAG="
                f"{requested!r}; using {CACHE_CONTRACT_TAG!r}"
            )
            console_output.safe_print(message)
            logging.warning(message)
        os.environ["BASE_APK_CACHE_TAG"] = CACHE_CONTRACT_TAG


# Enforce at import time so every Python entry point gets the same cache
# namespace before src.apk_cache evaluates CACHE_TAG.
enforce()
