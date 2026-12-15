"""Resolve patch-required Android versionCode values at runtime.

Google Play historical downloads require Android ``versionCode`` while patch
bundles commonly expose only ``versionName``. This module keeps that mapping
runtime-only and provider-driven: no app-specific versionCode table is stored in
the repository. Although it was built for the Play leg, the walk is the
pipeline-wide (package, versionName) -> versionCode resolver: any leg that
needs a code (APKPure's history endpoint, post-download identity validation,
the Play route) resolves it here from live provider listings instead of a
hardcoded config pin, and :func:`resolve_version_code` is the neutral entry
point for non-Play callers. The winning source of every adopted resolution
is recorded (see :func:`resolution_source`).

Hardening notes
---------------
* Providers are *evaluated* strictly in registry priority order and the
  first verified code wins, so adoption is deterministic by construction.
  The network probes themselves may run ahead speculatively: providers
  whose hosts are provably distinct (see ``_PROVIDER_HOST_GROUPS`` and
  the ``IDENTITY_HOST_GROUP`` module opt-in) start together in one
  batch, but their answers are classified and adopted only in priority
  order, waiting for each in turn. Providers sharing a host — and
  providers whose host is unknown, so independence cannot be proven —
  keep the original serial discipline, so the per-host bot-protection
  circuit breakers in ``utils.cf_aware_get`` are never raced by this
  module and no host ever receives parallel requests from the walk.
  ``PLAY_RESOLUTION_PARALLEL=0`` disables batching entirely.
* Each provider call is bounded by ``PLAY_RESOLUTION_PROVIDER_TIMEOUT``
  (default 180s) and the whole walk by ``PLAY_RESOLUTION_TOTAL_TIMEOUT``
  (default 900s); ``0`` disables a bound. The mechanism mirrors
  ``google_play_metadata._call_with_timeout`` (daemon thread, abandon on
  timeout) so every network-facing stage applies the same discipline.
* Every attempt is recorded in a ledger (resolved / no-code / mismatch /
  malformed / error / timeout / skipped). When resolution fails, the raised
  :class:`VersionCodeResolutionError` carries the full ledger so CI shows
  which provider failed and why without digging through INFO logs.
* When a download leg deadline is set (``DOWNLOAD_LEG_DEADLINE_UNIX``,
  exposed by HQ-A1 via ``run_budget.leg_deadline_unix()`` /
  ``run_budget.leg_remaining()``), the walk is capped by the time left
  in the leg: the effective total budget is ``min(total, leg
  remaining)`` and each provider attempt gets
  ``min(provider, total remaining, leg remaining)``. Without this the
  resolver's own 900 s total applied afresh to every candidate the
  download path resolved, so one leg could spend several x 900 s
  outside the run budget (Fresh-A A-F5). When the leg budget is
  exhausted the walk stops: remaining providers are recorded with the
  distinct ``budget-exhausted`` ledger outcome (not ``skipped`` /
  generic failure) and the failure is not memoised, so a later leg
  may retry. With no leg deadline set, behaviour is unchanged.
* Results are memoised for the rest of the process. Successes are always
  cached (and also written back through ``remember_version_code`` so the
  discovered-code fast path sees them even if the provider forgot to).
  Failures are cached only when every attempt answered deterministically
  (no-code / mismatch / malformed): a provider that *answered* will not
  change its mind within one run, while an errored or timed-out provider
  may succeed on a later retry (for example through the Tailscale rescue),
  so transient failures are never cached.
"""

from __future__ import annotations

import logging
import os
import re
import threading
import time
from dataclasses import dataclass

from src import run_budget
from src.versioning import VersionCandidate, discovered_version_code, remember_version_code


class VersionCodeResolutionError(RuntimeError):
    """Raised when an explicit patch version cannot be mapped to versionCode."""


# --------------------------------------------------------------------------- #
# Timeout policy (same shape as google_play_metadata: env-tunable seconds,
# ``0`` disables the bound, overruns are abandoned on a daemon thread).
# --------------------------------------------------------------------------- #
def _env_seconds(name: str, default: float) -> float:
    try:
        value = float(os.getenv(name, "").strip() or default)
    except ValueError:
        return default
    return value if value >= 0 else default


def _provider_timeout() -> float:
    return _env_seconds("PLAY_RESOLUTION_PROVIDER_TIMEOUT", 180.0)


def _total_timeout() -> float:
    return _env_seconds("PLAY_RESOLUTION_TOTAL_TIMEOUT", 900.0)


#: Ledger outcome recorded when the download *leg* budget (not this
#: walk's own total) is what stops resolution (Fresh-A A-F5).
BUDGET_EXHAUSTED_OUTCOME = "budget-exhausted"


def _leg_remaining() -> float | None:
    """Seconds left in the download leg budget; None when unset."""
    return run_budget.leg_remaining()


# --------------------------------------------------------------------------- #
# Host groups: which providers may be probed concurrently
# --------------------------------------------------------------------------- #
#: Host family each built-in identity provider is known to query. Two
#: providers may only be probed concurrently when their host groups
#: differ: ``utils.cf_aware_get`` keeps one bot-protection circuit
#: breaker per host, and a host must never see parallel requests from
#: this walk. A provider module may declare its own group via an
#: ``IDENTITY_HOST_GROUP`` attribute (taking precedence over this
#: table); a provider with no known group is never batched, because its
#: independence from its neighbours cannot be proven.
_PROVIDER_HOST_GROUPS: dict[str, str] = {
    "fdroid": "f-droid.org",
    "apkpure": "pureapk.com",
    "uptodown": "uptodown.com",
    "androidapksfree": "androidapksfree.com",
    "apkmirror": "apkmirror.com",
    "aptoide": "aptoide.com",
    "apkcombo": "apkcombo.com",
}


def _parallel_enabled() -> bool:
    return os.getenv("PLAY_RESOLUTION_PARALLEL", "").strip().lower() not in {
        "0",
        "false",
        "no",
        "off",
    }


def _host_group(provider_name: str, module) -> str | None:
    declared = getattr(module, "IDENTITY_HOST_GROUP", None)
    if isinstance(declared, str) and declared.strip():
        return declared.strip()
    return _PROVIDER_HOST_GROUPS.get(provider_name)


def _call_with_timeout(fn, timeout: float, what: str):
    """Run ``fn`` on a daemon thread, abandoning it after ``timeout`` seconds.

    Mirrors ``google_play_metadata._call_with_timeout``. A timed-out call
    cannot be killed; it is abandoned so the caller is never blocked past
    the deadline. ``timeout <= 0`` disables the bound.
    """
    if timeout <= 0:
        return fn()

    box: dict = {}

    def runner() -> None:
        try:
            box["value"] = fn()
        except BaseException as error:  # re-raised in the caller's thread
            box["error"] = error

    thread = threading.Thread(target=runner, name=f"play-resolve-{what}", daemon=True)
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        raise TimeoutError(f"{what} timed out after {timeout:g}s")
    if "error" in box:
        raise box["error"]
    return box.get("value")


# --------------------------------------------------------------------------- #
# Attempt ledger
# --------------------------------------------------------------------------- #
#: Minimum remaining total budget required to start another provider attempt.
_MIN_ATTEMPT_SECONDS = 0.25


#: Outcomes after which a provider's answer cannot change within one run.
_DETERMINISTIC_OUTCOMES = frozenset({"no-code", "mismatch", "malformed"})


@dataclass
class _Attempt:
    provider: str
    outcome: str
    detail: str = ""

    def describe(self) -> str:
        if self.detail:
            return f"{self.provider}: {self.outcome} ({self.detail})"
        return f"{self.provider}: {self.outcome}"


def _short(text: str, limit: int = 120) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


# --------------------------------------------------------------------------- #
# In-run memoisation
# --------------------------------------------------------------------------- #
_CacheKey = tuple[str, str, str | None, str | None]
_resolution_successes: dict[_CacheKey, VersionCandidate] = {}
_resolution_failures: dict[_CacheKey, str] = {}
#: Winning source per (package, versionName), recorded for every adopted
#: resolution so a stale or wrong source stays diagnosable after the fact.
_resolution_sources: dict[tuple[str, str], str] = {}
_cache_lock = threading.Lock()


def clear_resolution_cache() -> None:
    """Forget memoised resolutions (tests and mid-run network changes)."""
    with _cache_lock:
        _resolution_successes.clear()
        _resolution_failures.clear()
        _resolution_sources.clear()


def resolution_source(package: str, version_name: str) -> str | None:
    """Return which source produced the cached code for a release, if any."""
    with _cache_lock:
        return _resolution_sources.get((package.strip(), version_name.strip()))


def _record_source(package: str, version_name: str, source: str) -> None:
    with _cache_lock:
        _resolution_sources[(package.strip(), version_name.strip())] = source
    # RC-B B-11: the winning source was recorded but read only by tests, so
    # CI runs discarded the provenance the resolver exists to provide. Log
    # every adoption so the source ledger survives in the run log.
    logging.info(
        "versionCode resolution source for %s %s: %s", package, version_name, source
    )


def _cached_success(key: _CacheKey) -> VersionCandidate | None:
    with _cache_lock:
        return _resolution_successes.get(key)


def _cached_failure(key: _CacheKey) -> str | None:
    with _cache_lock:
        return _resolution_failures.get(key)


def _store_success(key: _CacheKey, resolved: VersionCandidate) -> None:
    with _cache_lock:
        _resolution_successes[key] = resolved
        _resolution_failures.pop(key, None)


def _store_failure(key: _CacheKey, message: str, attempts: list[_Attempt]) -> None:
    # Only cache when every provider actually answered; an error/timeout/
    # skipped attempt may succeed on a later retry in the same run.
    if not attempts or any(
        attempt.outcome not in _DETERMINISTIC_OUTCOMES for attempt in attempts
    ):
        return
    with _cache_lock:
        _resolution_failures[key] = message


def resolve_candidate(package: str, candidate: VersionCandidate | None) -> VersionCandidate | None:
    """Return a Play-ready candidate with an exact versionCode when required.

    ``None`` means the patch side has no version restriction
    (``any``/``null``), so the current Google Play release is intentionally
    used. Explicit candidates must carry a trustworthy Android versionCode
    before gplaydl is invoked; otherwise gplaydl would fetch the current release
    and only fail after downloading the wrong APK.
    """
    if candidate is None:
        return None

    # A non-raw candidate comes from explicit provider/config identity metadata
    # rather than unverified patch CLI display text, so its code is authoritative.
    # Raw patch output is deliberately re-verified: several patch sources print
    # numeric build/display identifiers that are not AndroidManifest versionCode.
    if candidate.code and candidate.raw is None:
        _record_source(package, candidate.name, "explicit-candidate")
        return candidate

    cache_key: _CacheKey = (package, candidate.name, candidate.code, candidate.raw)
    memoised = _cached_success(cache_key)
    if memoised is not None:
        logging.info(
            "🪪 Google Play reused in-run resolved versionCode %s for %s %s",
            memoised.code,
            package,
            candidate.name,
        )
        return memoised

    remembered = discovered_version_code(package, candidate.name)
    if remembered:
        logging.info(
            "🪪 Google Play reused dynamically discovered versionCode %s for %s %s",
            remembered,
            package,
            candidate.name,
        )
        _record_source(package, candidate.name, "discovered-cache")
        return VersionCandidate(name=candidate.name, code=remembered, raw=candidate.raw)

    # Check if candidate.raw carries explicit [versionCodes: ...] emitted by Morphe/ReVanced CLI
    if candidate.raw:
        cli_code_match = re.search(r"\[versionCodes:\s*([^\]]+)\]", candidate.raw, re.IGNORECASE)
        if cli_code_match:
            raw_codes = cli_code_match.group(1)
            arm64 = re.search(r"\bARM64(?:_V8A)?=(\d+)\b", raw_codes, re.IGNORECASE)
            any_code = re.search(r"\b[A-Za-z0-9_]+=(\d+)\b", raw_codes)
            match = arm64 or any_code
            if match:
                code_str = match.group(1)
                logging.info(
                    "🪪 Google Play resolved versionCode %s from CLI [versionCodes: ...] for %s %s",
                    code_str,
                    package,
                    candidate.name,
                )
                remember_version_code(package, candidate.name, code_str)
                _record_source(package, candidate.name, "patch-cli-metadata")
                return VersionCandidate(
                    name=candidate.name,
                    code=code_str,
                    raw=candidate.raw,
                )

    cached_failure = _cached_failure(cache_key)
    if cached_failure is not None:
        raise VersionCodeResolutionError(
            cached_failure + " [cached in-run failure; providers not retried]"
        )

    # Import lazily to avoid a registry import cycle during src initialization.
    from src import providers

    attempts: list[_Attempt] = []
    total_timeout = _total_timeout()
    leg_left_at_start = _leg_remaining()
    if leg_left_at_start is not None:
        # Cap this walk by whatever the leg has left (A-F5). A leg
        # budget also bounds the walk when the resolver total is
        # disabled (0), since the leg is the outer, shared budget.
        total_timeout = (
            min(total_timeout, leg_left_at_start)
            if total_timeout > 0
            else leg_left_at_start
        )
    per_provider_timeout = _provider_timeout()
    deadline = time.monotonic() + total_timeout if total_timeout > 0 else None

    def budget_left() -> float | None:
        lefts: list[float] = []
        if deadline is not None:
            lefts.append(max(0.0, deadline - time.monotonic()))
        leg_left = _leg_remaining()
        if leg_left is not None:
            lefts.append(max(0.0, leg_left))
        return min(lefts) if lefts else None

    def leg_exhausted() -> bool:
        leg_left = _leg_remaining()
        return leg_left is not None and leg_left < _MIN_ATTEMPT_SECONDS

    def record_budget_stop(provider_name: str) -> None:
        if leg_exhausted():
            attempts.append(
                _Attempt(
                    provider_name,
                    BUDGET_EXHAUSTED_OUTCOME,
                    "download leg budget exhausted",
                )
            )
        else:
            attempts.append(
                _Attempt(provider_name, "skipped", "total resolution budget exhausted")
            )

    def effective_timeout(provider_name: str) -> float | None:
        """Bound for one call, or ``None`` when the budget is already gone.

        A new attempt is only started when at least
        ``_MIN_ATTEMPT_SECONDS`` of the total budget remains: less than one
        network round trip cannot produce a meaningful provider answer, and
        the floor keeps the skip decision stable against timer granularity.
        """
        left = budget_left()
        if left is not None and left < _MIN_ATTEMPT_SECONDS:
            record_budget_stop(provider_name)
            return None
        timeout = per_provider_timeout
        if left is not None:
            timeout = min(timeout, left) if timeout > 0 else left
        return timeout

    def succeed(resolved: VersionCandidate, source: str) -> VersionCandidate:
        # Guarantee the discovered-code table is updated even when the
        # provider that found the code did not remember it itself.
        remember_version_code(package, candidate.name, resolved.code or "")
        if resolved.name != candidate.name:
            remember_version_code(package, resolved.name, resolved.code or "")
        result = VersionCandidate(
            name=resolved.name,
            code=resolved.code,
            raw=candidate.raw,
        )
        _store_success(cache_key, result)
        _record_source(package, candidate.name, source)
        return result

    def peek_timeout() -> float | None:
        """Bound for a new attempt, without recording a ``skipped`` entry.

        ``None`` means the total budget is effectively exhausted. Batched
        probes compute all bounds up front but must record skips in
        registry order during evaluation, hence this side-effect-free
        twin of :func:`effective_timeout`.
        """
        left = budget_left()
        if left is not None and left < _MIN_ATTEMPT_SECONDS:
            return None
        timeout = per_provider_timeout
        if left is not None:
            timeout = min(timeout, left) if timeout > 0 else left
        return timeout

    def evaluate(provider_name: str, proposed) -> VersionCandidate | None:
        """Classify one provider's raw answer; return the verified candidate.

        Appends to the ledger unless the provider produced an adoptable
        identity. The checks and their order are exactly the historical
        serial ones, shared by the serial and batched probe paths.
        """
        if not isinstance(proposed, list) or len(proposed) != 1:
            attempts.append(
                _Attempt(provider_name, "malformed", "expected exactly one candidate back")
            )
            return None
        resolved = proposed[0]
        if not isinstance(resolved, VersionCandidate):
            attempts.append(
                _Attempt(provider_name, "malformed", "result is not a VersionCandidate")
            )
            return None
        if not current.name_matches(resolved.name):
            attempts.append(
                _Attempt(provider_name, "mismatch", f"returned {resolved.describe()}")
            )
            logging.warning(
                "Ignoring %s version identity %s for requested %s",
                provider_name,
                resolved.describe(),
                current.describe(),
            )
            return None
        if not resolved.code:
            attempts.append(
                _Attempt(provider_name, "no-code", f"returned {resolved.describe()}")
            )
            return None
        logging.info(
            "🪪 Google Play dynamically resolved %s -> versionCode %s via %s",
            current.name,
            resolved.code,
            provider_name,
        )
        return resolved

    def attempt_serial(
        provider_name: str, resolver, timeout: float
    ) -> tuple[str, VersionCandidate] | None:
        """One provider attempt with the historical serial discipline."""
        try:
            proposed = _call_with_timeout(
                lambda: resolver(package, [current]), timeout, provider_name
            )
        except TimeoutError as error:
            attempts.append(_Attempt(provider_name, "timeout", _short(error)))
            logging.info(
                "Google Play versionCode lookup via %s timed out for %s %s: %s",
                provider_name,
                package,
                current.name,
                error,
            )
            return None
        except Exception as error:
            attempts.append(
                _Attempt(
                    provider_name, "error", _short(f"{type(error).__name__}: {error}")
                )
            )
            logging.info(
                "Google Play versionCode lookup via %s failed for %s %s: %s",
                provider_name,
                package,
                current.name,
                error,
            )
            return None
        resolved = evaluate(provider_name, proposed)
        return (provider_name, resolved) if resolved is not None else None

    def cross_check_batch(
        bounds: list,
        slots: dict[str, dict],
        threads: dict[str, threading.Thread],
        winner_provider: str,
        winner: VersionCandidate,
    ) -> None:
        """Log disagreements from batch probes that already answered.

        Batched probes fetch several sources concurrently; once a winner
        is adopted in priority order the remaining answers cost nothing to
        compare, so a source reporting a different code for the same
        release is surfaced instead of silently dropped. The winner keeps
        its value (registry priority); the downloaded APK's aapt identity
        remains the final ground truth.
        """
        for provider_name, _resolver, _bound in bounds:
            if provider_name == winner_provider:
                continue
            thread = threads.get(provider_name)
            slot = slots.get(provider_name)
            if thread is None or slot is None or thread.is_alive():
                continue
            proposed = slot.get("value")
            if not isinstance(proposed, list) or len(proposed) != 1:
                continue
            other = proposed[0]
            if not isinstance(other, VersionCandidate) or not other.code:
                continue
            if other.code != winner.code and current.name_matches(other.name):
                logging.warning(
                    "⚠️  versionCode disagreement for %s %s: %s reports %s, "
                    "%s reports %s; using %s by registry priority "
                    "(aapt verifies the downloaded APK)",
                    package,
                    current.name,
                    winner_provider,
                    winner.code,
                    provider_name,
                    other.code,
                    winner_provider,
                )

    def attempt_batch(batch: list) -> tuple[str, VersionCandidate] | None:
        """Probe one batch, adopting strictly in registry priority order.

        Single-entry batches are exactly the historical serial attempt.
        Larger batches (distinct known host groups only) start every
        probe together, then wait for and classify each in order, so the
        ledger contents and the adopted identity match the serial walk
        while the wall-clock cost approaches the slowest probe on the
        adoption path instead of the sum of all probes.
        """
        if len(batch) == 1:
            provider_name, resolver = batch[0]
            timeout = effective_timeout(provider_name)
            if timeout is None:
                return None
            return attempt_serial(provider_name, resolver, timeout)

        bounds = [(name, resolver, peek_timeout()) for name, resolver in batch]
        if sum(1 for _name, _resolver, bound in bounds if bound is not None) <= 1:
            # Nothing worth overlapping; keep the exact serial shape.
            for provider_name, resolver, _bound in bounds:
                timeout = effective_timeout(provider_name)
                if timeout is None:
                    continue
                resolved = attempt_serial(provider_name, resolver, timeout)
                if resolved is not None:
                    return resolved
            return None

        slots: dict[str, dict] = {}
        threads: dict[str, threading.Thread] = {}
        started = time.monotonic()
        for provider_name, resolver, bound in bounds:
            if bound is None:
                continue
            slot: dict = {}
            slots[provider_name] = slot

            def runner(resolver=resolver, slot=slot) -> None:
                try:
                    slot["value"] = resolver(package, [current])
                except BaseException as error:  # classified by the caller
                    slot["error"] = error

            thread = threading.Thread(
                target=runner, name=f"play-resolve-{provider_name}", daemon=True
            )
            threads[provider_name] = thread
            thread.start()

        for provider_name, _resolver, bound in bounds:
            if bound is None:
                record_budget_stop(provider_name)
                continue
            thread = threads[provider_name]
            if bound > 0:
                thread.join(max(0.0, started + bound - time.monotonic()))
            else:
                thread.join()
            slot = slots[provider_name]
            if thread.is_alive():
                # Abandoned, exactly like a _call_with_timeout overrun: the
                # daemon thread may still finish (and remember a code)
                # later, a hazard the serial walk already accepts.
                attempts.append(
                    _Attempt(
                        provider_name,
                        "timeout",
                        f"{provider_name} timed out after {bound:g}s",
                    )
                )
                logging.info(
                    "Google Play versionCode lookup via %s timed out for %s %s",
                    provider_name,
                    package,
                    current.name,
                )
                continue
            if "error" in slot:
                error = slot["error"]
                if isinstance(error, TimeoutError):
                    attempts.append(_Attempt(provider_name, "timeout", _short(error)))
                    logging.info(
                        "Google Play versionCode lookup via %s timed out for %s %s: %s",
                        provider_name,
                        package,
                        current.name,
                        error,
                    )
                else:
                    attempts.append(
                        _Attempt(
                            provider_name,
                            "error",
                            _short(f"{type(error).__name__}: {error}"),
                        )
                    )
                    logging.info(
                        "Google Play versionCode lookup via %s failed for %s %s: %s",
                        provider_name,
                        package,
                        current.name,
                        error,
                    )
                continue
            resolved = evaluate(provider_name, slot.get("value"))
            if resolved is not None:
                cross_check_batch(bounds, slots, threads, provider_name, resolved)
                return (provider_name, resolved)
        return None

    # Prefer the registry's dedicated identity resolvers, then automatically use
    # any future provider that implements the same hook. This keeps the policy
    # generic as providers are added or removed.
    current = candidate
    walk: list[tuple[str, object, str | None]] = []
    for provider_name in providers.identity_resolution_order():
        module = providers.IDENTITY_MODULES.get(provider_name)
        resolver = getattr(module, "resolve_candidate_identities", None) if module else None
        if resolver is None:
            continue
        walk.append((provider_name, resolver, _host_group(provider_name, module)))

    # Group consecutive providers into probe batches. A batch may only
    # contain providers with distinct, known host groups; a provider whose
    # host is unknown forms a serial barrier (it runs alone, and nothing
    # after it starts until it has finished), because its independence
    # from its neighbours cannot be proven.
    batches: list[list[tuple[str, object]]] = []
    if _parallel_enabled():
        batch: list[tuple[str, object]] = []
        groups: set[str] = set()
        for provider_name, resolver, group in walk:
            if group is None:
                if batch:
                    batches.append(batch)
                    batch, groups = [], set()
                batches.append([(provider_name, resolver)])
            elif group in groups:
                batches.append(batch)
                batch, groups = [(provider_name, resolver)], {group}
            else:
                batch.append((provider_name, resolver))
                groups.add(group)
        if batch:
            batches.append(batch)
    else:
        batches = [
            [(provider_name, resolver)] for provider_name, resolver, _group in walk
        ]

    for batch in batches:
        outcome = attempt_batch(batch)
        if outcome is not None:
            provider_name, resolved = outcome
            return succeed(resolved, provider_name)

    # Public history indexes can lag a new or regional Play release. Google
    # Play's own details response safely fills that gap only for its current
    # release: both versionName and versionCode must exactly match the patch
    # candidate. Historical mismatches still fail closed below.
    from src import google_play_metadata

    timeout = effective_timeout("google-play-metadata")
    if timeout is not None:
        # The metadata fallback manages its own dispenser/lookup timeouts and
        # may legitimately need longer than one registry provider, so it is
        # bounded by the remaining total budget rather than the per-provider
        # cap. With no total budget configured there is no resolver-level cap.
        left = budget_left()
        metadata_timeout = left if left is not None else 0.0
        try:
            proposed = _call_with_timeout(
                lambda: google_play_metadata.resolve_candidate_identities(package, [current]),
                metadata_timeout,
                "google-play-metadata",
            )
        except TimeoutError as error:
            attempts.append(_Attempt("google-play-metadata", "timeout", _short(error)))
        except Exception as error:
            # Isolate the fallback like every other provider: callers rely on
            # VersionCodeResolutionError as the only failure contract.
            attempts.append(
                _Attempt(
                    "google-play-metadata",
                    "error",
                    _short(f"{type(error).__name__}: {error}"),
                )
            )
            logging.info(
                "Google Play versionCode lookup via current Play metadata failed "
                "for %s %s: %s",
                package,
                current.name,
                error,
            )
        else:
            if (
                isinstance(proposed, list)
                and len(proposed) == 1
                and isinstance(proposed[0], VersionCandidate)
            ):
                resolved = proposed[0]
                if not current.name_matches(resolved.name):
                    attempts.append(
                        _Attempt(
                            "google-play-metadata",
                            "mismatch",
                            f"current release is {resolved.describe()}",
                        )
                    )
                elif not resolved.code:
                    attempts.append(
                        _Attempt("google-play-metadata", "no-code", "no current identity")
                    )
                else:
                    logging.info(
                        "🪪 Google Play dynamically resolved %s -> versionCode %s "
                        "via current Play metadata",
                        current.name,
                        resolved.code,
                    )
                    return succeed(resolved, "google-play-metadata")
            else:
                attempts.append(
                    _Attempt("google-play-metadata", "malformed", "unexpected result shape")
                )

    summary = "; ".join(attempt.describe() for attempt in attempts) or (
        "no identity resolvers available"
    )
    message = (
        f"could not dynamically resolve Android versionCode for {package} {candidate.name}; "
        "refusing to fetch Google Play current release for an explicitly versioned patch; "
        f"attempts: {summary}"
    )
    _store_failure(cache_key, message, attempts)
    logging.warning("🪪 %s", message)
    raise VersionCodeResolutionError(message)


def resolve_version_code(package: str, version_name: str, *, context: str) -> str:
    """Resolve one (package, versionName) to its Android versionCode.

    Provider-neutral entry point for legs other than Google Play (APKPure
    history lookups, identity validation, ...). ``context`` names the
    calling leg and is woven into the failure message so the log shows
    which leg needed the code. Raises :class:`VersionCodeResolutionError`
    carrying the per-source ledger when no source can determine the code;
    callers must not substitute a hardcoded literal in that case.
    """
    candidate = VersionCandidate(name=version_name)
    try:
        resolved = resolve_candidate(package, candidate)
    except VersionCodeResolutionError as error:
        raise VersionCodeResolutionError(
            f"versionCode resolution for {context} failed: {error}"
        ) from error
    if resolved is None or not resolved.code:
        raise VersionCodeResolutionError(
            f"versionCode resolution for {context} failed: no source "
            f"determined a code for {package} {version_name}"
        )
    return resolved.code
