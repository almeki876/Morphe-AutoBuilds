"""Resolve current-release identities from Google Play metadata.

Google Play exposes versionName and versionCode together through its details
response.  This module is the single place that queries that identity so both
patch-version resolution and update monitoring use the same authenticated,
device-profile-aware implementation.

Robustness design
-----------------
* Infrastructure failures (local dispenser cannot start, authentication fails,
  lookup hangs) are told apart from per-package outcomes (package not found,
  incomplete details).  Only the former count towards disabling Google Play.
* After ``GPLAYDL_MAX_INFRA_FAILURES`` (default 2) consecutive infrastructure
  failures Google Play is considered unavailable for the rest of the process.
  Before this, every call re-launched the local dispenser (~1 minute each) so a
  dead dispenser consumed the whole job timeout.
* The dispenser start-up and each lookup are bounded by timeouts
  (``GPLAYDL_DISPENSER_START_TIMEOUT`` default 900s, ``GPLAYDL_LOOKUP_TIMEOUT``
  default 180s) so a hang cannot block the caller indefinitely.
* ``current_release_identity(..., strict=True)`` raises typed exceptions so
  callers can distinguish "give up on Google Play" from "this package failed".
  The default (``strict=False``) keeps the historical contract: never raise,
  return ``None``.
* Failures are logged at WARNING with exception *type names only* (no messages,
  which may carry credentials).  They used to be logged at INFO and were
  invisible in CI.
* ``current_release_identity_detailed`` adds a labelled fallback chain on top
  of the authenticated route: when Google Play cannot be used (dispenser or
  auth infrastructure down, or a partially configured credential set), the
  public Play Store web page is parsed as a last resort.  The web page reliably exposes
  versionName (JSON-LD ``softwareVersion``) but *not* versionCode, so web
  results carry ``confidence="estimated"`` and a name-only identity, while
  authenticated FDFE details results are ``confidence="verified"``.  Callers
  that only need the historical contract keep using
  ``current_release_identity``.
* Successful identities are cached per package for
  ``GPLAYDL_METADATA_CACHE_TTL`` seconds (default 600) so repeated probes in
  one job do not re-run the dispenser/auth/details chain.  Per-package
  failure reasons are kept for diagnostics via ``last_lookup_failure``.
"""

from __future__ import annotations

import json
import logging
import os
import re
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any, TypeVar
from urllib.parse import quote

from src import local_gplaydl_dispenser
from src.gplaydl_profile_retry import ordered_priority_profiles
from src.versioning import VersionCandidate, remember_version_code

T = TypeVar("T")


# --------------------------------------------------------------------------- #
# Exceptions
# --------------------------------------------------------------------------- #
class GooglePlayError(Exception):
    """Base class for Google Play metadata failures (messages are log-safe)."""


class PlayLookupError(GooglePlayError):
    """A single lookup failed; trying another package may still work."""


class PlayUnavailableError(GooglePlayError):
    """Google Play is unusable for this process; callers should stop trying."""


class PlayNotConfiguredError(PlayUnavailableError):
    """No Google Play credentials are configured at all."""


# --------------------------------------------------------------------------- #
# Labelled lookup results
# --------------------------------------------------------------------------- #
CONFIDENCE_VERIFIED = "verified"
CONFIDENCE_ESTIMATED = "estimated"
CONFIDENCE_NONE = "none"

SOURCE_DETAILS = "gplaydl-details"
SOURCE_PROFILE = "gplaydl-profile"
SOURCE_WEB = "play-web"
SOURCE_NONE = "none"


@dataclass(frozen=True)
class PlayIdentityResult:
    """Outcome of a current-release lookup, with confidence and provenance.

    ``confidence`` is ``"verified"`` when the identity (versionName *and*
    versionCode) came from an authenticated Google Play details response,
    ``"estimated"`` when it came from the public web page (versionName only;
    ``identity.code`` is ``None``), and ``"none"`` when no identity could be
    obtained.  ``failure`` carries a credential-free, human-readable reason
    whenever ``identity`` is ``None`` (or when a fallback had to be used).
    ``failure_kind`` is one of ``not_configured``, ``unavailable``,
    ``lookup``, ``timeout``, ``no_identity``, ``unexpected``, ``invalid``.
    """

    identity: VersionCandidate | None
    confidence: str
    source: str
    failure: str | None = None
    failure_kind: str | None = None

    @property
    def verified(self) -> bool:
        return self.confidence == CONFIDENCE_VERIFIED and self.identity is not None


# --------------------------------------------------------------------------- #
# Configuration helpers
# --------------------------------------------------------------------------- #
def _env_int(name: str, default: int) -> int:
    try:
        value = int(os.getenv(name, "").strip() or default)
    except ValueError:
        return default
    return value if value >= 0 else default


def _max_infra_failures() -> int:
    return max(1, _env_int("GPLAYDL_MAX_INFRA_FAILURES", 2))


def _dispenser_start_timeout() -> int:
    # Safety net only.  A cold start (git clone + go build + docker pull) took
    # about 6 minutes on CI, so this must stay well above that; the dispenser
    # module enforces tighter per-phase timeouts itself.
    return _env_int("GPLAYDL_DISPENSER_START_TIMEOUT", 900)


def _lookup_timeout() -> int:
    return _env_int("GPLAYDL_LOOKUP_TIMEOUT", 180)


# --------------------------------------------------------------------------- #
# Process-wide health state
# --------------------------------------------------------------------------- #
class _Health:
    def __init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        self.failures = 0
        self.unavailable_reason: str | None = None
        self.last_error: str | None = None
        self.last_counted_reason: str | None = None


_health = _Health()
_health_lock = threading.Lock()


def play_health() -> dict[str, Any]:
    """Snapshot of Google Play health, for reports and diagnostics."""
    with _health_lock:
        snapshot = {
            "available": _health.unavailable_reason is None,
            "consecutive_failures": _health.failures,
            "unavailable_reason": _health.unavailable_reason,
            "last_error": _health.last_error,
        }
    with _state_lock:
        snapshot["cached_identities"] = len(_identity_cache)
    snapshot["web_fallback_enabled"] = _web_fallback_enabled()
    return snapshot


def reset_health() -> None:
    """Forget recorded failures (mainly for tests)."""
    with _health_lock:
        _health.reset()
    _clear_lookup_state()


def _record_success() -> None:
    with _health_lock:
        _health.failures = 0
        _health.last_counted_reason = None


def _mark_unavailable(reason: str) -> PlayUnavailableError:
    with _health_lock:
        _health.last_error = reason
        if _health.unavailable_reason is None:
            _health.unavailable_reason = reason
    logging.warning("Google Play disabled for this process: %s", reason)
    return PlayUnavailableError(reason)


def _record_failure(reason: str) -> GooglePlayError:
    """Count an infrastructure failure; return the exception the caller raises.

    Returns ``PlayLookupError`` while below the threshold and
    ``PlayUnavailableError`` once Google Play has been given up on.
    """
    limit = _max_infra_failures()
    with _health_lock:
        # HQ-C-05: count once per root cause. The dispenser layer and
        # this layer used to both count the same underlying failure
        # (and one lookup could report it twice), so a single incident
        # tripped the process-wide disable after one retry. Consecutive
        # repeats of the identical reason are the same root cause; a
        # success or a *different* reason counts again.
        if reason != _health.last_counted_reason:
            _health.failures += 1
            _health.last_counted_reason = reason
        _health.last_error = reason
        failures = _health.failures
        tripped = failures >= limit or _health.unavailable_reason is not None
        if tripped and _health.unavailable_reason is None:
            _health.unavailable_reason = reason
    if tripped:
        logging.warning(
            "Google Play disabled for this process after %d infrastructure "
            "failure(s): %s",
            failures,
            reason,
        )
        return PlayUnavailableError(reason)
    logging.warning(
        "Google Play infrastructure failure (%d/%d): %s", failures, limit, reason
    )
    return PlayLookupError(reason)


def _raise_if_unavailable() -> None:
    with _health_lock:
        reason = _health.unavailable_reason
    if reason:
        raise PlayUnavailableError(f"disabled earlier in this run: {reason}")


# --------------------------------------------------------------------------- #
# Lookup state: identity cache, route provenance, per-package failure reasons
# --------------------------------------------------------------------------- #
_state_lock = threading.Lock()
_identity_cache: dict[str, tuple[float, PlayIdentityResult]] = {}
_route_sources: dict[str, str] = {}
_last_failures: dict[str, str] = {}


def _clear_lookup_state() -> None:
    with _state_lock:
        _identity_cache.clear()
        _route_sources.clear()
        _last_failures.clear()


def _cache_ttl() -> int:
    return _env_int("GPLAYDL_METADATA_CACHE_TTL", 600)


def _cache_get(package: str) -> PlayIdentityResult | None:
    ttl = _cache_ttl()
    if ttl <= 0:
        return None
    with _state_lock:
        entry = _identity_cache.get(package)
        if entry is None:
            return None
        stored_at, result = entry
        if time.monotonic() - stored_at > ttl:
            _identity_cache.pop(package, None)
            return None
        return result


def _cache_put(package: str, result: PlayIdentityResult) -> None:
    if result.identity is None or _cache_ttl() <= 0:
        return
    with _state_lock:
        _identity_cache[package] = (time.monotonic(), result)


def _record_route_source(package: str, source: str) -> None:
    with _state_lock:
        _route_sources[package] = source


def _take_route_source(package: str) -> str:
    with _state_lock:
        return _route_sources.pop(package, SOURCE_DETAILS)


def _record_failure_reason(package: str, failure: str | None) -> None:
    with _state_lock:
        if failure:
            _last_failures[package] = failure
        else:
            _last_failures.pop(package, None)


def last_lookup_failure(package: str) -> str | None:
    """Most recent credential-free failure reason for ``package``, if any."""
    with _state_lock:
        return _last_failures.get(package)


# --------------------------------------------------------------------------- #
# Timeout helper
# --------------------------------------------------------------------------- #
def _call_with_timeout(fn: Callable[[], T], timeout: int, what: str) -> T:
    """Run ``fn`` in a daemon thread and give up waiting after ``timeout`` seconds.

    A timed-out call cannot be killed; it is abandoned (daemon thread) so the
    caller is never blocked past the deadline.  ``timeout <= 0`` disables this.
    """
    if timeout <= 0:
        return fn()

    box: dict[str, Any] = {}

    def runner() -> None:
        try:
            box["value"] = fn()
        except BaseException as error:  # re-raised in the caller's thread
            box["error"] = error

    thread = threading.Thread(target=runner, name=f"gplay-{what}", daemon=True)
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        raise TimeoutError(f"{what} timed out after {timeout}s")
    if "error" in box:
        raise box["error"]
    return box["value"]


def _remember(package: str, current: VersionCandidate) -> None:
    """Persist the versionCode; failing to do so must not lose the identity."""
    try:
        remember_version_code(package, current.name, current.code or "")
    except Exception as error:
        logging.warning(
            "Could not remember version code for %s: %s",
            package,
            type(error).__name__,
        )


# --------------------------------------------------------------------------- #
# gplaydl access
# --------------------------------------------------------------------------- #
def _authenticate(arch: str, dispenser: str | None, email: str | None):
    """Obtain the primary auth token.

    Returns ``None`` when gplaydl yields no token (the caller may fall back to
    device profiles).  An exception is an infrastructure failure.
    """
    try:
        from gplaydl.auth import ensure_auth
    except ImportError as error:
        raise _mark_unavailable(
            f"gplaydl is not importable: {type(error).__name__}"
        ) from None
    try:
        auth = ensure_auth(
            arch=arch,
            dispenser_url=dispenser,
            email=email,
        )
    except Exception as error:
        raise _record_failure(
            f"authentication failed: {type(error).__name__}"
        ) from None
    if auth:
        _record_success()
    return auth


def _current_details(
    package: str,
    arch: str,
    dispenser: str | None,
    email: str | None,
):
    """Fetch current details through the pinned gplaydl implementation."""
    from gplaydl.api import get_details

    auth = _authenticate(arch, dispenser, email)
    return get_details(package, auth) if auth else None


def _profile_details(
    package: str,
    arch: str,
    dispenser: str | None,
    email: str | None,
    stats: dict[str, int] | None = None,
) -> Iterable[Any]:
    """Yield Play details from each priority device profile.

    ``stats["auth_ok"]`` (optional) counts profiles that produced an auth
    token, letting callers tell "no auth anywhere" from "package not found".
    """
    from gplaydl.api import get_details
    from gplaydl.auth import fetch_token_for_profile
    from gplaydl.profiles import get_priority_profiles

    preferred = os.getenv("GPLAYDL_PREFERRED_PROFILE", "").strip() or None
    profiles = ordered_priority_profiles(get_priority_profiles(arch), preferred)
    for key, profile in profiles:
        try:
            auth = fetch_token_for_profile(
                profile,
                dispenser_url=dispenser,
                email=email,
            )
            if auth:
                if stats is not None:
                    stats["auth_ok"] = stats.get("auth_ok", 0) + 1
                yield get_details(package, auth)
        except Exception as error:
            logging.info(
                "Google Play current identity profile %s failed for %s: %s",
                key,
                package,
                type(error).__name__,
            )


def _identity(details: Any, package: str) -> VersionCandidate | None:
    # RC-C C-A11: the requested package used to be the getattr default, so
    # a response object lacking the field (attribute drift) silently passed
    # the package check. Require the field to be present and equal.
    returned_package = str(getattr(details, "package", "") or "").strip()
    name = str(getattr(details, "version_string", "") or "").strip()
    code = str(getattr(details, "version_code", "") or "").strip()
    if returned_package != package or not name or not code.isdigit():
        return None
    return VersionCandidate(name=name, code=code)


def _has_bootstrap_credentials() -> bool:
    email = (
        os.getenv("GPLAYDL_EMAIL", "").strip()
        or os.getenv("GPLAY_EMAIL", "").strip()
    )
    return bool(email and os.getenv("GPLAY_AAS_TOKEN", "").strip())


def _context() -> tuple[str, str | None, str | None] | None:
    """Prepare the shared Google Play metadata authentication context.

    A preconfigured dispenser API key is sufficient. When it is absent, the
    existing email+AAS credentials may bootstrap the ephemeral local dispenser,
    which then publishes its generated key/URL into the process environment.

    Returns ``None`` when no credentials are configured.  Raises
    ``PlayLookupError`` / ``PlayUnavailableError`` when the dispenser cannot be
    brought up; once Google Play has been given up on, this fails immediately
    instead of relaunching the dispenser.
    """
    if not os.getenv("GPLAYDL_API_KEY", "").strip() and not _has_bootstrap_credentials():
        return None

    _raise_if_unavailable()
    try:
        _call_with_timeout(
            local_gplaydl_dispenser.ensure_running,
            _dispenser_start_timeout(),
            "local dispenser startup",
        )
    except Exception as error:
        # local_gplaydl_dispenser redacts credentials from its messages, so the
        # first line is safe to surface (it is the actual reason for the failure).
        detail = (str(error).strip().splitlines() or [""])[0][:200]
        raise _record_failure(
            f"local dispenser startup failed: {type(error).__name__}"
            + (f": {detail}" if detail else "")
        ) from None

    if not os.getenv("GPLAYDL_API_KEY", "").strip():
        # Bootstrap finished without publishing a key: gplaydl cannot proceed.
        raise _record_failure("local dispenser did not publish an API key") from None

    arch = os.getenv("GPLAYDL_ARCH", "arm64").strip() or "arm64"
    dispenser = os.getenv("GPLAYDL_DISPENSER_URL", "").strip() or None
    email = (
        os.getenv("GPLAYDL_EMAIL", "").strip()
        or os.getenv("GPLAY_EMAIL", "").strip()
        or None
    )
    return arch, dispenser, email


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #
def _lookup_identity(package: str) -> VersionCandidate | None:
    context = _context()
    if context is None:
        raise PlayNotConfiguredError("no Google Play credentials configured")
    arch, dispenser, email = context

    from gplaydl.api import get_details

    auth = _authenticate(arch, dispenser, email)
    first = None
    if auth:
        try:
            first = get_details(package, auth)
        except Exception as error:
            raise PlayLookupError(
                f"details request failed: {type(error).__name__}"
            ) from None
    current = _identity(first, package) if first is not None else None
    if current is not None:
        _record_route_source(package, SOURCE_DETAILS)
        _remember(package, current)
        return current

    stats = {"auth_ok": 1 if auth else 0}
    for details in _profile_details(package, arch, dispenser, email, stats=stats):
        current = _identity(details, package)
        if current is not None:
            _record_success()
            _record_route_source(package, SOURCE_PROFILE)
            _remember(package, current)
            return current

    if not stats["auth_ok"]:
        # Not one profile could even authenticate: infrastructure, not package.
        raise _record_failure("no usable auth token from any device profile") from None
    _record_success()
    return None


# --------------------------------------------------------------------------- #
# Public web page fallback (estimated identity: versionName only)
# --------------------------------------------------------------------------- #
_WEB_DETAILS_URL = (
    "https://play.google.com/store/apps/details?id={package}&hl=en_US&gl=US"
)
_LD_JSON_RE = re.compile(
    r'<script[^>]*type="application/ld\+json"[^>]*>(.*?)</script>',
    re.DOTALL | re.IGNORECASE,
)
# Post-2022 store pages embed the version in an array literal such as
# [[["1.2.3"]]] inside the AF_initDataCallback payloads.
_WEB_VERSION_RE = re.compile(r'\[\[\["([0-9][0-9A-Za-z.\-]*)"\]\]')

# Failure kinds for which the authenticated route never really ran, so the
# public web page is worth trying as a last resort.  ``no_identity`` is
# excluded: Play answered, so a web page (different region/rollout cohort)
# is not a trustworthy substitute.  ``not_configured`` only qualifies when
# some Play-related setting is present (a partially configured deployment);
# with nothing configured at all, Play metadata is simply not in use and
# substituting web data would change long-standing behaviour.
_WEB_FALLBACK_KINDS = frozenset({"unavailable", "lookup", "timeout", "unexpected"})
_PARTIAL_CONFIG_VARS = (
    "GPLAYDL_EMAIL",
    "GPLAY_EMAIL",
    "GPLAY_AAS_TOKEN",
    "GPLAYDL_DISPENSER_URL",
)


def _play_partially_configured() -> bool:
    return any(os.getenv(name, "").strip() for name in _PARTIAL_CONFIG_VARS)


def _web_fallback_applies(failure_kind: str | None) -> bool:
    if failure_kind in _WEB_FALLBACK_KINDS:
        return True
    return failure_kind == "not_configured" and _play_partially_configured()


def _web_fallback_enabled() -> bool:
    return os.getenv("GPLAYDL_WEB_FALLBACK", "1").strip().lower() not in {
        "0",
        "false",
        "no",
        "off",
    }


def _parse_web_identity(html: str, package: str) -> VersionCandidate | None:
    """Extract a name-only identity from a public Play Store details page.

    The page's JSON-LD ``SoftwareApplication`` block carries
    ``softwareVersion``; versionCode is not reliably exposed publicly, so
    the returned candidate always has ``code=None``.  Anything that does not
    look like a real version (e.g. "Varies with device") is rejected.
    """
    names: list[str] = []
    for block in _LD_JSON_RE.findall(html):
        try:
            data = json.loads(block)
        except ValueError:
            continue
        entries = data if isinstance(data, list) else [data]
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            url = str(entry.get("url") or "")
            if url and f"id={package}" not in url:
                continue
            version = entry.get("softwareVersion")
            if isinstance(version, str) and version.strip():
                names.append(version.strip())
    if not names:
        match = _WEB_VERSION_RE.search(html)
        if match:
            names.append(match.group(1))
    for name in names:
        if not any(char.isdigit() for char in name) or len(name) > 40:
            continue
        try:
            return VersionCandidate(name=name, code=None)
        except ValueError:
            continue
    return None


def _web_release_identity(package: str) -> tuple[VersionCandidate | None, str | None]:
    """Fetch the public details page; return ``(identity, failure_reason)``."""
    from src import utils

    url = _WEB_DETAILS_URL.format(package=quote(package, safe=""))
    try:
        response = utils.cf_aware_get(url, retries=1, timeout=15)
    except Exception as error:
        return None, f"play-web request failed: {type(error).__name__}"
    try:
        status = getattr(response, "status_code", None)
        if status != 200:
            return None, f"play-web returned HTTP {status}"
        html = response.text or ""
    except Exception as error:
        return None, f"play-web response unreadable: {type(error).__name__}"
    finally:
        close = getattr(response, "close", None)
        if callable(close):
            try:
                close()
            except Exception:
                pass
    identity = _parse_web_identity(html, package)
    if identity is None:
        return None, "play-web page did not expose a usable version"
    return identity, None


def _lookup_identity_detailed(package: str) -> PlayIdentityResult:
    """Run the authenticated lookup and label the outcome."""
    try:
        candidate = _call_with_timeout(
            lambda: _lookup_identity(package),
            _lookup_timeout(),
            "Google Play lookup",
        )
    except PlayNotConfiguredError as error:
        return PlayIdentityResult(
            None, CONFIDENCE_NONE, SOURCE_NONE, str(error), "not_configured"
        )
    except PlayUnavailableError as error:
        return PlayIdentityResult(
            None, CONFIDENCE_NONE, SOURCE_NONE, str(error), "unavailable"
        )
    except PlayLookupError as error:
        return PlayIdentityResult(
            None, CONFIDENCE_NONE, SOURCE_NONE, str(error), "lookup"
        )
    except TimeoutError:
        failure = _record_failure(f"lookup timed out after {_lookup_timeout()}s")
        kind = (
            "unavailable"
            if isinstance(failure, PlayUnavailableError)
            else "timeout"
        )
        return PlayIdentityResult(None, CONFIDENCE_NONE, SOURCE_NONE, str(failure), kind)
    except Exception as error:
        return PlayIdentityResult(
            None,
            CONFIDENCE_NONE,
            SOURCE_NONE,
            f"unexpected {type(error).__name__}",
            "unexpected",
        )
    if candidate is not None:
        return PlayIdentityResult(
            candidate, CONFIDENCE_VERIFIED, _take_route_source(package)
        )
    return PlayIdentityResult(
        None,
        CONFIDENCE_NONE,
        SOURCE_DETAILS,
        "Google Play answered without a usable identity",
        "no_identity",
    )


def current_release_identity_detailed(
    package: str, *, strict: bool = False, web_fallback: bool = True
) -> PlayIdentityResult:
    """Look up the current Play identity with confidence/source labelling.

    Fallback chain: per-package cache -> authenticated gplaydl details
    (primary profile, then device profiles) -> public web page (only when
    the authenticated route could not run at all; disable with
    ``web_fallback=False`` or ``GPLAYDL_WEB_FALLBACK=0``).

    ``strict=True`` mirrors ``current_release_identity``: raises
    ``PlayUnavailableError`` / ``PlayLookupError`` for Google Play failures,
    but still returns a result (with ``identity=None``) when Play answered
    and the package identity was simply absent. With ``strict=True`` an
    estimated (web-sourced) identity is likewise never returned: only a
    verified identity counts as a successful strict lookup, so an
    estimate-only outcome raises instead (AO2-X-04).
    """
    if not package:
        return PlayIdentityResult(
            None, CONFIDENCE_NONE, SOURCE_NONE, "empty package name", "invalid"
        )
    cached = _cache_get(package)
    if cached is not None:
        if strict and cached.confidence == CONFIDENCE_ESTIMATED:
            # AO2-X-04: a cached estimate is still an estimate; strict
            # callers must not receive it as a successful lookup.
            if cached.failure_kind in {"not_configured", "unavailable"}:
                raise PlayUnavailableError(
                    cached.failure or "Google Play unavailable"
                )
            raise PlayLookupError(
                cached.failure
                or "only an estimated identity is available"
            )
        return cached

    result = _lookup_identity_detailed(package)
    if result.identity is not None:
        _cache_put(package, result)
        _record_failure_reason(package, None)
        return result

    reasons = [result.failure] if result.failure else []
    if web_fallback and _web_fallback_enabled() and _web_fallback_applies(result.failure_kind):
        web_identity, web_reason = _web_release_identity(package)
        if web_identity is not None:
            if strict:
                # AO2-X-04: a name-only, web-sourced identity is an
                # estimate, not a verified identity. Strict callers
                # asked for failure signalling, so do not return it;
                # fall through to the strict raise below instead.
                reasons.append(
                    "only an estimated (name-only, web-sourced) identity "
                    f"is available for {package}"
                )
            else:
                estimated = PlayIdentityResult(
                    web_identity,
                    CONFIDENCE_ESTIMATED,
                    SOURCE_WEB,
                    failure=result.failure,
                    failure_kind=result.failure_kind,
                )
                _cache_put(package, estimated)
                _record_failure_reason(package, result.failure)
                logging.info(
                    "Google Play current identity for %s from public web page "
                    "(estimated, name only): %s",
                    package,
                    web_identity.name,
                )
                return estimated
        if web_reason:
            reasons.append(web_reason)

    failure_text = "; ".join(reason for reason in reasons if reason) or None
    _record_failure_reason(package, failure_text)
    logging.info(
        "Google Play current identity lookup failed for %s: %s",
        package,
        failure_text,
    )
    if strict:
        if result.failure_kind in {"not_configured", "unavailable"}:
            raise PlayUnavailableError(failure_text or "Google Play unavailable")
        if result.failure_kind in {"lookup", "timeout", "unexpected"}:
            raise PlayLookupError(failure_text or "Google Play lookup failed")
    return PlayIdentityResult(
        None,
        CONFIDENCE_NONE,
        result.source,
        failure_text,
        result.failure_kind,
    )


def current_release_identity(
    package: str, *, strict: bool = False
) -> VersionCandidate | None:
    """Return Google Play's current package/versionName/versionCode identity.

    The primary account/profile is preferred. Device-profile variants are
    checked only if the primary details response is unavailable or incomplete.
    No APK bytes are downloaded.  When the authenticated route cannot run at
    all, a name-only identity parsed from the public Play Store page may be
    returned instead (see ``current_release_identity_detailed`` for the
    labelled variant that exposes this distinction).

    ``strict=False`` (default) never raises and returns ``None`` on any failure.
    ``strict=True`` raises:
      * ``PlayUnavailableError`` - Google Play is unusable; stop calling it.
      * ``PlayLookupError``      - this lookup failed; others may still work.
    and still returns ``None`` when Play answered but the package identity was
    absent or incomplete (not a failure of Google Play itself).

    AO2-X-04: an estimated (name-only, web-sourced) identity is NEVER
    returned by this function, in either mode -- it is not authoritative
    enough to persist as the current version or to drive a build. Use
    ``current_release_identity_detailed`` and check ``.confidence``
    explicitly when the estimate itself is what you want.
    """
    if not package:
        return None
    result = current_release_identity_detailed(package, strict=strict)
    if result.identity is not None and result.confidence == CONFIDENCE_ESTIMATED:
        logging.warning(
            "Google Play current identity for %s is only an estimated "
            "(name-only, web-sourced) identity; refusing it",
            package,
        )
        return None
    return result.identity


def resolve_candidate_identities(
    package: str,
    candidates: list[VersionCandidate],
) -> list[VersionCandidate]:
    """Enrich only patch candidates matching a current Play identity exactly."""
    resolved = list(candidates)
    if not package or not resolved:
        return resolved

    try:
        context = _context()
        if context is None:
            return resolved
        arch, dispenser, email = context
        first_details = _current_details(package, arch, dispenser, email)
        if first_details is None:
            logging.info("Google Play current identity lookup returned no auth token")
            return resolved
    except Exception as error:
        logging.info(
            "Google Play current identity lookup failed for %s: %s",
            package,
            type(error).__name__,
        )
        return resolved

    seen: set[tuple[str, str]] = set()
    for details in (first_details,):
        current = _identity(details, package)
        if current is None:
            logging.info("Google Play current identity was incomplete for %s", package)
            continue
        seen.add((current.name, current.code or ""))
        for index, requested in enumerate(candidates):
            if not requested.matches(current.name, current.code):
                continue
            resolved[index] = VersionCandidate(
                name=current.name,
                code=current.code,
                raw=requested.raw,
            )
            _remember(package, current)
            logging.info(
                "✓ Google Play current metadata resolved patch-required Android "
                "identity %s -> %s",
                requested.describe(),
                resolved[index].describe(),
            )

    unresolved = [
        requested
        for index, requested in enumerate(candidates)
        if resolved[index].code is None
    ]
    if unresolved:
        try:
            for details in _profile_details(package, arch, dispenser, email):
                current = _identity(details, package)
                if current is None or (current.name, current.code or "") in seen:
                    continue
                seen.add((current.name, current.code or ""))
                for index, requested in enumerate(candidates):
                    if resolved[index].code is not None:
                        continue
                    if not requested.matches(current.name, current.code):
                        continue
                    resolved[index] = VersionCandidate(
                        name=current.name,
                        code=current.code,
                        raw=requested.raw,
                    )
                    _remember(package, current)
                    logging.info(
                        "✓ Google Play device-profile metadata resolved "
                        "patch-required Android identity %s -> %s",
                        requested.describe(),
                        resolved[index].describe(),
                    )
                if all(candidate.code is not None for candidate in resolved):
                    break
        except Exception as error:
            logging.info(
                "Google Play device-profile identity lookup failed for %s: %s",
                package,
                type(error).__name__,
            )

    still_unresolved = [
        requested
        for index, requested in enumerate(candidates)
        if resolved[index].code is None
    ]
    if still_unresolved and seen:
        observed = ", ".join(f"{name} ({code})" for name, code in sorted(seen))
        logging.info(
            "Google Play current identities for %s did not exactly match the "
            "patch request: %s",
            package,
            observed,
        )
    return resolved
