"""Cross-run provider circuit breaker (W2-01 / C1-02).

Provider health previously had no memory beyond a single process:
when a provider died, roughly ninety matrix jobs across three
download passes each walked the dead provider's full failure path
before moving on.  This module is the shared memory.

State lives in ``provider-health-state.json`` at the repository
root and is committed by the persist-successful-state job in the
same transaction style as ``last-tags.json`` (see
``scripts/save_successful_state.py``):

- a download leg loads the committed state at process start;
- every provider attempt is recorded in-process;
- at exit the leg appends its outcomes to
  ``provider-outcomes/<app>-<source>.json`` (uploaded to the run's
  draft as a transfer asset) AND refreshes the on-disk state file,
  so the later passes of the same job (primary -> Japan -> rescue
  are separate processes sharing one workspace) already see the
  earlier passes' failures;
- the persist job merges the collected outcome files into the
  committed state, so the next run starts from this run's health.

Semantics are fail-safe, never fail-inventive: the breaker can only
*skip* a provider, it can never manufacture a success, and every
download still genuinely succeeds or fails on its own bytes.  If
filtering would empty a chain entirely, the full chain is returned
(the normal failure path then applies).  A provider whose circuit
is open becomes half-open after the cooldown: one probe attempt is
allowed, and its outcome either closes the circuit (success) or
re-opens it for another cooldown (failure).

Configuration (environment, read at call time):
``PROVIDER_BREAKER_THRESHOLD`` — consecutive failures that open a
circuit (default 3); ``PROVIDER_BREAKER_COOLDOWN_SECONDS`` — how
long an open circuit skips its provider (default 3600);
``PROVIDER_HEALTH_STATE_PATH`` — state file location override.
"""

from __future__ import annotations

import json
import logging
import os
import uuid
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path

STATE_FILENAME = "provider-health-state.json"
OUTCOMES_DIRNAME = "provider-outcomes"
STATE_VERSION = 1
#: Repository root (this module lives in ``src/``).  The default state
#: path is anchored here, never to the process CWD: a CWD-relative
#: path silently read an empty health state (and wrote a stray one)
#: when tooling ran outside the repository root (PDCA P-86).
REPO_ROOT = Path(__file__).resolve().parent.parent

_state: dict | None = None
_outcomes: list[dict] = []
#: Identity of this process for demotion accounting when no CI run id
#: is available: repeated attempts inside one process are one piece
#: of evidence, not several (PDCA P-04).
_process_run_id = f"local-{uuid.uuid4().hex}"


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _parse_time(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def threshold() -> int:
    try:
        return max(1, int(os.getenv("PROVIDER_BREAKER_THRESHOLD", "3")))
    except ValueError:
        return 3


def cooldown() -> timedelta:
    try:
        seconds = float(os.getenv("PROVIDER_BREAKER_COOLDOWN_SECONDS", "3600"))
    except ValueError:
        seconds = 3600.0
    return timedelta(seconds=max(0.0, seconds))


def state_path() -> Path:
    override = os.getenv("PROVIDER_HEALTH_STATE_PATH")
    if override:
        return Path(override)
    return REPO_ROOT / STATE_FILENAME


def _safe_int(value: object) -> int:
    """Counter value from state JSON; anything malformed counts as 0.

    Booleans, nulls, strings and floats in a hand-edited or
    future-format state file must never raise inside the merge or
    ordering paths (PDCA P-75).  Negative counters clamp to 0.
    """
    if isinstance(value, bool) or not isinstance(value, int):
        return 0
    return max(0, value)


def _safe_time(value: object) -> str | None:
    return value if _parse_time(value) is not None else None  # type: ignore[return-value]


def empty_state() -> dict:
    return {
        "version": STATE_VERSION,
        "providers": {},
        "apps": {},
        "applied_outcomes": {},
    }


def _app_entry(state: dict, app: str, provider: str) -> dict:
    """Per-(app, provider) counters (HQ-PORD, FB-08).

    Breaker/order accounting is keyed by (app, provider): one app's
    failures on a provider must not demote that provider for other
    apps.  ``gate_rejections`` counts self-inflicted (identity-gate)
    rejections separately -- visible, but never used for demotion.
    """
    apps = state.setdefault("apps", {})
    if not isinstance(apps, dict):
        apps = {}
        state["apps"] = apps
    app_entry = apps.get(app)
    if not isinstance(app_entry, dict):
        app_entry = {}
        apps[app] = app_entry
    per_provider = app_entry.get("providers")
    if not isinstance(per_provider, dict):
        per_provider = {}
        app_entry["providers"] = per_provider
    entry = per_provider.get(provider)
    if not isinstance(entry, dict):
        entry = {}
        per_provider[provider] = entry
    for field in (
        "successes",
        "failures",
        "consecutive_failures",
        "gate_rejections",
        "infra_failures",
        "cache_hits",
    ):
        entry[field] = _safe_int(entry.get(field))
    for field in ("opened_at", "last_success_at", "last_outcome_at", "last_failure_at"):
        entry[field] = _safe_time(entry.get(field))
    runs = entry.get("failure_runs")
    entry["failure_runs"] = (
        [run for run in runs if isinstance(run, str) and run]
        if isinstance(runs, list)
        else []
    )
    causes = entry.get("failure_causes")
    entry["failure_causes"] = (
        {
            str(cause): _safe_int(count)
            for cause, count in causes.items()
            if isinstance(cause, str) and cause and _safe_int(count)
        }
        if isinstance(causes, dict)
        else {}
    )
    return entry


def app_provider_stats(state: dict, app: str) -> dict[str, dict]:
    """Recorded per-provider counters for one app ({} when none)."""
    apps = state.get("apps")
    if not isinstance(apps, dict):
        return {}
    app_entry = apps.get(app)
    if not isinstance(app_entry, dict):
        return {}
    per_provider = app_entry.get("providers")
    return per_provider if isinstance(per_provider, dict) else {}


def last_successful_provider(state: dict, app: str) -> str | None:
    """Provider with the newest recorded success for ``app``."""
    best: tuple[datetime, str] | None = None
    for provider, entry in app_provider_stats(state, app).items():
        if not isinstance(entry, dict) or _safe_int(entry.get("successes")) <= 0:
            continue
        moment = _parse_time(entry.get("last_success_at")) or datetime.min.replace(
            tzinfo=timezone.utc
        )
        if best is None or moment > best[0]:
            best = (moment, provider)
    return best[1] if best else None


def load_state(path: Path | None = None) -> dict:
    """Load breaker state from disk; a missing file is an empty state.

    A corrupt file raises ``ValueError``: silently resetting health
    would hide an open circuit, the same reasoning that makes
    ``last-tags.json`` fail closed on corruption.  Callers that must
    never break a download (the chain filter) catch this and fall
    back to attempting every provider.
    """
    target = path or state_path()
    try:
        text = target.read_text(encoding="utf-8")
    except FileNotFoundError:
        return empty_state()
    try:
        state = json.loads(text)
    except json.JSONDecodeError as error:
        raise ValueError(f"corrupt provider health state {target}: {error}") from error
    if not isinstance(state, dict) or not isinstance(state.get("providers"), dict):
        raise ValueError(f"invalid provider health state {target}")
    return normalize_state(state, target)


def normalize_state(state: dict, target: Path | None = None) -> dict:
    """Validate and sanitize a loaded state in place (PDCA P-75).

    The top-level shape and the format version are strict: an unknown
    version raises instead of being silently reinterpreted, so the
    persist merge fails closed and the download-side caller falls
    back to attempting every provider.  Inner values are sanitized:
    malformed counters become 0, malformed timestamps become None,
    and non-dict entries are dropped, so a hand-edited or partially
    migrated file can never raise inside ordering or merging.
    """
    where = f" {target}" if target else ""
    version = state.get("version", STATE_VERSION)
    if isinstance(version, bool) or version != STATE_VERSION:
        raise ValueError(
            f"unsupported provider health state version {version!r}{where}"
        )
    state["version"] = STATE_VERSION
    providers = state.get("providers")
    if not isinstance(providers, dict):
        raise ValueError(f"invalid provider health state{where}")
    state["providers"] = {
        name: entry
        for name, entry in providers.items()
        if isinstance(name, str) and name and isinstance(entry, dict)
    }
    for name in list(state["providers"]):
        _entry(state, name)
    apps = state.get("apps", {})
    if not isinstance(apps, dict):
        apps = {}
    state["apps"] = {
        app: entry
        for app, entry in apps.items()
        if isinstance(app, str) and app and isinstance(entry, dict)
    }
    for app, app_entry in list(state["apps"].items()):
        per_provider = app_entry.get("providers")
        if not isinstance(per_provider, dict):
            app_entry["providers"] = {}
            continue
        app_entry["providers"] = {
            name: entry
            for name, entry in per_provider.items()
            if isinstance(name, str) and name and isinstance(entry, dict)
        }
        for name in list(app_entry["providers"]):
            _app_entry(state, app, name)
    applied = state.get("applied_outcomes", {})
    state["applied_outcomes"] = (
        {
            key: value
            for key, value in applied.items()
            if isinstance(key, str) and isinstance(value, str)
        }
        if isinstance(applied, dict)
        else {}
    )
    return state


def save_state(state: dict, path: Path | None = None) -> None:
    target = path or state_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(target.name + ".tmp")
    temporary.write_text(
        json.dumps(state, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    temporary.replace(target)


def current_state() -> dict:
    """Process-wide state, lazily loaded; never raises."""
    global _state
    if _state is None:
        try:
            _state = load_state()
        except (OSError, ValueError) as error:
            logging.warning(
                "⚠️  Provider breaker state unavailable (%s); "
                "attempting every provider.",
                error,
            )
            _state = empty_state()
    return _state


def reset_for_tests() -> None:
    global _state, _outcomes
    _state = None
    _outcomes = []


def _entry(state: dict, provider: str) -> dict:
    providers = state.get("providers")
    if not isinstance(providers, dict):
        providers = {}
        state["providers"] = providers
    entry = providers.get(provider)
    if not isinstance(entry, dict):
        entry = {}
        providers[provider] = entry
    for field in ("consecutive_failures", "total_failures", "total_successes"):
        entry[field] = _safe_int(entry.get(field))
    for field in ("opened_at", "last_outcome_at", "last_failure_at"):
        entry[field] = _safe_time(entry.get(field))
    failure_apps = entry.get("failure_apps")
    entry["failure_apps"] = (
        [name for name in failure_apps if isinstance(name, str) and name]
        if isinstance(failure_apps, list)
        else []
    )
    return entry


def is_available(
    state: dict, provider: str, *, now: datetime | None = None
) -> bool:
    """True when the provider may be attempted (closed or half-open)."""
    entry = state.get("providers", {}).get(provider)
    if not isinstance(entry, dict):
        return True
    opened_at = _parse_time(entry.get("opened_at"))
    if opened_at is None:
        return True
    return (now or _utcnow()) - opened_at >= cooldown()


def apply_outcome(
    state: dict,
    provider: str,
    success: bool,
    *,
    now: datetime | None = None,
    app: str | None = None,
    run_id: str | None = None,
    cause: str | None = None,
) -> dict:
    """Fold one attempt outcome into ``state`` (mutates and returns it).

    The global (provider-wide) entry is the safety net for genuine
    provider outages.  When ``app`` is known the outcome is ALSO
    folded into the per-(app, provider) counters that drive per-app
    ordering and per-app circuit filtering (HQ-PORD, FB-08).

    The global circuit opens only on evidence of a provider-wide
    outage (PDCA P-03): at least ``threshold`` consecutive failures
    within one cooldown window, spanning at least two distinct
    apps.  One app's repeated failures open only that app's
    per-(app, provider) circuit; they must not skip the provider
    for every other app.  A failed half-open probe re-opens the
    global circuit regardless of which app probed.

    ``run_id`` identifies the run that produced the attempt.
    Demotion evidence counts distinct failure runs, so repeated
    passes/candidates inside one run are one piece of evidence
    (PDCA P-04).  Callers that do not identify a run get a unique
    bucket per call (the historical per-attempt semantics).
    ``cause`` is recorded in the per-app ``failure_causes`` tally so
    a demotion's basis stays auditable after the fact.
    """
    moment = now or _utcnow()
    entry = _entry(state, provider)
    entry["last_outcome_at"] = moment.isoformat()
    if success:
        entry["total_successes"] += 1
        entry["consecutive_failures"] = 0
        entry["failure_apps"] = []
        entry["opened_at"] = None
    else:
        opened_at = _parse_time(entry.get("opened_at"))
        half_open_probe = (
            opened_at is not None and moment - opened_at >= cooldown()
        )
        last_failure = _parse_time(entry.get("last_failure_at"))
        if (
            last_failure is not None
            and moment - last_failure > cooldown()
            and not half_open_probe
        ):
            # A stale streak is not evidence of a current outage:
            # failures days apart must not accumulate into a
            # provider-wide circuit opening.
            entry["consecutive_failures"] = 0
            entry["failure_apps"] = []
        entry["total_failures"] += 1
        entry["consecutive_failures"] += 1
        entry["last_failure_at"] = moment.isoformat()
        bucket = app or f"unknown:{moment.isoformat()}:{entry['consecutive_failures']}"
        if bucket not in entry["failure_apps"]:
            entry["failure_apps"].append(bucket)
        if entry["consecutive_failures"] >= threshold() and (
            half_open_probe or len(set(entry["failure_apps"])) >= 2
        ):
            # Opens the circuit — or, for a failed half-open probe,
            # re-opens it for a fresh cooldown.
            entry["opened_at"] = moment.isoformat()
    if app:
        app_entry = _app_entry(state, app, provider)
        app_entry["last_outcome_at"] = moment.isoformat()
        if success:
            app_entry["successes"] += 1
            app_entry["consecutive_failures"] = 0
            app_entry["opened_at"] = None
            app_entry["last_success_at"] = moment.isoformat()
        else:
            app_entry["failures"] += 1
            app_entry["consecutive_failures"] += 1
            app_entry["last_failure_at"] = moment.isoformat()
            cause_key = cause or "provider"
            app_entry["failure_causes"][cause_key] = (
                _safe_int(app_entry["failure_causes"].get(cause_key)) + 1
            )
            run_bucket = run_id or f"attempt:{uuid.uuid4().hex}"
            if run_bucket not in app_entry["failure_runs"]:
                app_entry["failure_runs"].append(run_bucket)
            if app_entry["consecutive_failures"] >= threshold():
                app_entry["opened_at"] = moment.isoformat()
    return state


def record_gate_rejection(state: dict, app: str | None, provider: str) -> None:
    """Count a self-inflicted gate rejection for visibility only.

    Never touches any failure counter, consecutive-failure streak or
    circuit timestamp, so it can never demote a provider (FB-08).
    """
    if app:
        entry = _app_entry(state, app, provider)
        entry["gate_rejections"] = _safe_int(entry.get("gate_rejections")) + 1


def record_infra_failure(
    state: dict, app: str | None, provider: str, cause: str
) -> None:
    """Count an infrastructure failure for visibility only (P-04).

    Exit-node, dispenser, authentication, region and timeout
    failures say nothing about whether the provider can serve this
    app, so they never demote it and never open its circuit.  They
    are tallied separately so the basis of any later demotion --
    which counts only provider-attributable failures -- stays
    auditable.
    """
    if app:
        entry = _app_entry(state, app, provider)
        entry["infra_failures"] = _safe_int(entry.get("infra_failures")) + 1
        entry["failure_causes"][cause] = (
            _safe_int(entry["failure_causes"].get(cause)) + 1
        )


def record_cache_hit(state: dict, app: str | None, provider: str) -> None:
    """Count a cache-served success without crediting the provider.

    The bytes came from the base-APK cache, not from this provider
    in this run; crediting the provider would inflate the success
    history that ordering decisions rest on (PDCA P-56).  The hit
    is tallied separately for visibility.
    """
    if app:
        entry = _app_entry(state, app, provider)
        entry["cache_hits"] = _safe_int(entry.get("cache_hits")) + 1


#: Causes for which a failure is NOT counted against the provider
#: (HQ-H-14): the bytes were rejected by our own identity gates --
#: the provider delivered *something*; counting our deterministic
#: rejection as a provider outage poisons the cross-run health state
#: and can circuit-open a healthy provider for every app.
SELF_INFLICTED_CAUSES = frozenset({"identity", "deterministic", "self"})

#: Causes meaning no attempt ever happened (PDCA P-03): the provider
#: has no config for the app, so nothing was tried.  Recording these
#: as failures fabricated a failure history (fdroid/github each had
#: 13 phantom failures) that polluted ordering and opened the
#: provider-wide circuit for unrelated apps.
NO_ATTEMPT_CAUSES = frozenset({"no_provider_config", "no-config"})

#: Causes attributable to our own infrastructure rather than to the
#: provider's ability to serve the app (PDCA P-04): never demotion
#: evidence, never circuit evidence.
INFRASTRUCTURE_CAUSES = frozenset(
    {
        "infrastructure",
        "network",
        "timeout",
        "auth",
        "region",
        "dispenser",
        "exit_node",
        "bot_protection",
    }
)

#: Cause marking a success served from the base-APK cache (P-56).
CACHE_CAUSE = "cache"


def record_outcome(
    provider: str,
    success: bool,
    *,
    cause: str | None = None,
    app: str | None = None,
) -> None:
    """Record an attempt in the process state and the outcomes log.

    ``cause`` (HQ-H-14): pass ``"identity"`` when the attempt failed
    because our own deterministic identity/signer gates rejected the
    delivered bytes.  Such failures are logged in the outcomes file
    (with their cause, so the persist merge can see them) but are
    NOT folded into the breaker state: they are not provider
    failures and must not open the provider's circuit.  With ``app``
    they are counted only in that app's ``gate_rejections`` tally.

    ``app`` (HQ-PORD): when the caller knows which app the attempt
    served, the outcome is additionally keyed (app, provider) so
    per-app ordering/circuit decisions use this app's history only.
    The record carries the app explicitly (flush_outcomes also
    stamps the leg's app, which is the same value in practice).
    """
    run_id = os.getenv("GITHUB_RUN_ID") or _process_run_id
    record: dict = {
        "provider": provider,
        "success": bool(success),
        "at": _utcnow().isoformat(),
        # Part of the record's stable identity (see outcome_key):
        # the run that produced the attempt.
        "run_id": run_id,
        **({"app": app} if app else {}),
        **({"cause": cause} if cause else {}),
    }
    if not success and cause in NO_ATTEMPT_CAUSES:
        # Nothing was attempted (PDCA P-03): keep the record for
        # visibility, but no counter anywhere may move.
        _outcomes.append(record)
        return
    if not success and cause in SELF_INFLICTED_CAUSES:
        record_gate_rejection(current_state(), app, provider)
        _outcomes.append(record)
        return
    if not success and cause in INFRASTRUCTURE_CAUSES:
        record_infra_failure(current_state(), app, provider, cause)
        _outcomes.append(record)
        return
    if success and cause == CACHE_CAUSE:
        record_cache_hit(current_state(), app, provider)
        _outcomes.append(record)
        return
    apply_outcome(
        current_state(), provider, success, app=app, run_id=run_id, cause=cause
    )
    _outcomes.append(record)


def _app_available(
    state: dict, app: str, provider: str, *, now: datetime | None = None
) -> bool:
    """Per-(app, provider) circuit check (FB-08 granularity)."""
    entry = app_provider_stats(state, app).get(provider)
    if not isinstance(entry, dict):
        return True
    opened_at = _parse_time(entry.get("opened_at"))
    if opened_at is None:
        return True
    return (now or _utcnow()) - opened_at >= cooldown()


def filter_chain(
    chain: list[str] | tuple[str, ...],
    *,
    now: datetime | None = None,
    app: str | None = None,
) -> tuple[list[str], list[str]]:
    """Split ``chain`` into (attemptable, circuit-skipped) providers.

    A provider is skipped when its GLOBAL circuit is open (provider-
    wide outage safety net) or -- when ``app`` is given -- when its
    per-(app, provider) circuit is open.  One app's failures never
    skip the provider for a different app (FB-08).

    If every provider is circuit-open the full chain is returned as
    attemptable: the breaker may save time, never turn a run into a
    guaranteed failure.
    """
    state = current_state()
    attemptable: list[str] = []
    skipped: list[str] = []
    for provider in chain:
        if is_available(state, provider, now=now) and (
            app is None or _app_available(state, app, provider, now=now)
        ):
            attemptable.append(provider)
        else:
            skipped.append(provider)
    if not attemptable and chain:
        logging.warning(
            "⚠️  All providers are circuit-open (%s); attempting the "
            "full chain anyway.",
            ", ".join(skipped),
        )
        return list(chain), []
    if skipped:
        logging.warning(
            "⏭️  Circuit-open provider(s) skipped: %s",
            ", ".join(skipped),
        )
    return attemptable, skipped


def flush_outcomes(directory: Path, app: str, source: str) -> Path | None:
    """Persist this process's outcomes for the persist job to merge.

    Appends to ``<directory>/<app>-<source>.json`` (the primary,
    Japan and rescue passes of one leg share a workspace and run
    sequentially) and refreshes the on-disk state file so the next
    pass in the same workspace sees this pass's outcomes.  Returns
    the outcomes file path, or None when nothing was recorded.
    Best-effort: a flush failure must never fail a download leg.
    """
    global _outcomes
    try:
        save_state(current_state())
    except OSError as error:
        logging.warning("⚠️  Could not refresh provider health state: %s", error)
    if not _outcomes:
        return None
    target = directory / f"{app}-{source}.json"
    recorded = list(_outcomes)
    _outcomes = []
    # Stamp the leg identity onto each record: together with the run
    # id and timestamp it forms the stable key the persist merge
    # deduplicates on (see outcome_key).
    for record in recorded:
        record.setdefault("app", app)
        record.setdefault("source", source)
    try:
        directory.mkdir(parents=True, exist_ok=True)
        existing: list = []
        if target.is_file():
            try:
                loaded = json.loads(target.read_text(encoding="utf-8"))
                if isinstance(loaded, list):
                    existing = loaded
            except (OSError, json.JSONDecodeError) as error:
                # A corrupt outcomes file would otherwise be silently
                # replaced below, erasing the recorded provider history
                # that ordering decisions are based on.
                logging.warning(
                    "⚠️  Provider outcomes file %s unreadable (%s); starting fresh",
                    target, error,
                )
                existing = []
        target.write_text(
            json.dumps(existing + recorded, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
    except OSError as error:
        logging.warning("⚠️  Could not write provider outcomes: %s", error)
        return None
    return target


def outcome_key(record: dict) -> str:
    """Stable identity of one recorded outcome (E3-02 idempotency).

    The key covers everything that makes a record unique: the run
    that produced it, the leg (app/source) that recorded it, the
    provider, the outcome and the attempt timestamp (microsecond
    precision; attempts are network operations, so two genuine
    attempts never share a timestamp).  Records written before the
    identity fields existed simply have empty components.
    """
    return "|".join(
        [
            str(record.get("run_id") or ""),
            str(record.get("app") or ""),
            str(record.get("source") or ""),
            str(record.get("provider") or ""),
            "1" if record.get("success") else "0",
            str(record.get("at") or ""),
        ]
    )


def apply_outcome_records(state: dict, records: list[dict]) -> dict:
    """Merge recorded outcome files' entries into ``state`` in order.

    Intrinsically idempotent (audit E3-02): every applied record's
    :func:`outcome_key` is stored in ``state["applied_outcomes"]``
    and a record whose key is already present is skipped, so
    applying the same outcomes twice -- including once via
    persist-successful-state and once via the failed-run fallback --
    yields identical state without relying on the workflow gate.
    Watermark entries more than 30 days older than the newest
    outcome seen are pruned (never ones applied by this call);
    outcome files are per-run drafts, so nothing that old is ever
    re-presented.
    """
    applied = state.setdefault("applied_outcomes", {})
    if not isinstance(applied, dict):
        applied = {}
        state["applied_outcomes"] = applied
    ordered = sorted(
        (record for record in records if isinstance(record, dict)),
        key=lambda record: str(record.get("at") or ""),
    )
    added: set[str] = set()
    newest: datetime | None = None
    for record in ordered:
        moment = _parse_time(record.get("at"))
        if moment is not None and (newest is None or moment > newest):
            newest = moment
        provider = record.get("provider")
        if not isinstance(provider, str) or not provider:
            continue
        key = outcome_key(record)
        if key in applied:
            continue
        record_app = record.get("app")
        record_app = record_app if isinstance(record_app, str) and record_app else None
        cause = record.get("cause")
        cause = cause if isinstance(cause, str) and cause else None
        if not record.get("success") and cause in NO_ATTEMPT_CAUSES:
            # PDCA P-03: no attempt happened; watermark only.
            applied[key] = str(record.get("at") or "")
            added.add(key)
            continue
        if not record.get("success") and cause in SELF_INFLICTED_CAUSES:
            # HQ-H-14: our own gates' rejection -- recorded for
            # visibility, never counted as a provider failure.
            record_gate_rejection(state, record_app, provider)
            applied[key] = str(record.get("at") or "")
            added.add(key)
            continue
        if not record.get("success") and cause in INFRASTRUCTURE_CAUSES:
            record_infra_failure(state, record_app, provider, cause)
            applied[key] = str(record.get("at") or "")
            added.add(key)
            continue
        if record.get("success") and cause == CACHE_CAUSE:
            record_cache_hit(state, record_app, provider)
            applied[key] = str(record.get("at") or "")
            added.add(key)
            continue
        record_run = record.get("run_id")
        if not isinstance(record_run, str) or not record_run:
            # Pre-run-id records: bucket by day so a burst of
            # same-day attempts is one piece of demotion evidence.
            record_run = f"legacy:{str(record.get('at') or '')[:10]}"
        apply_outcome(
            state,
            provider,
            bool(record.get("success")),
            now=moment or _utcnow(),
            app=record_app,
            run_id=record_run,
            cause=cause,
        )
        applied[key] = str(record.get("at") or "")
        added.add(key)
    for value in applied.values():
        parsed = _parse_time(value)
        if parsed is not None and (newest is None or parsed > newest):
            newest = parsed
    if newest is not None:
        cutoff = newest - timedelta(days=30)
        for key, value in list(applied.items()):
            if key in added:
                continue
            parsed = _parse_time(value)
            if parsed is not None and parsed < cutoff:
                del applied[key]
    return state


def _parse_outcome_key(key: str) -> dict | None:
    """Inverse of :func:`outcome_key` for watermark records."""
    parts = key.split("|", 5)
    if len(parts) != 6:
        return None
    run_id, app, source, provider, success, at = parts
    if not provider:
        return None
    return {
        "run_id": run_id,
        "app": app or None,
        "source": source,
        "provider": provider,
        "success": success == "1",
        "at": at,
    }


def prune_unattempted_outcomes(
    state: dict,
    is_unattempted: Callable[[str | None, str], bool],
) -> int:
    """Remove phantom failure history for never-attempted providers.

    Migration for PDCA P-03: before the fix, a provider with no
    config for an app was recorded as a failure without any network
    attempt (fdroid/github each accumulated 13 such records, which
    polluted per-app ordering and opened the provider-wide circuit
    for unrelated apps).  ``is_unattempted(app, provider)`` decides
    whether a recorded failure could not have been a real attempt
    (the caller owns config knowledge; this module stays
    dependency-free for the no-deps persist job).

    Matching failure records are removed from the watermark, the
    failure totals are decremented by exactly those records, and
    the streak/circuit fields are rebuilt by replaying the
    remaining records, so no phantom keeps a circuit open or a
    provider demoted.  Successes, gate rejections, infrastructure
    tallies and cache hits are untouched.  Returns the number of
    phantom records removed; idempotent.
    """
    normalize_state(state)
    applied = state["applied_outcomes"]
    records: list[dict] = []
    phantom_keys: list[str] = []
    for key in list(applied):
        record = _parse_outcome_key(key)
        if record is None:
            continue
        if not record["success"] and is_unattempted(
            record["app"], record["provider"]
        ):
            phantom_keys.append(key)
        else:
            records.append(record)
    if not phantom_keys:
        return 0
    for key in phantom_keys:
        record = _parse_outcome_key(key)
        del applied[key]
        if record is None:
            continue
        provider = record["provider"]
        if provider in state["providers"]:
            entry = _entry(state, provider)
            entry["total_failures"] = max(0, entry["total_failures"] - 1)
        app = record["app"]
        if app and app in state["apps"]:
            per_provider = state["apps"][app].get("providers", {})
            if provider in per_provider:
                app_entry = _app_entry(state, app, provider)
                app_entry["failures"] = max(0, app_entry["failures"] - 1)

    # Rebuild streak/circuit/run evidence from what remains.
    replay = empty_state()
    for record in sorted(records, key=lambda item: item["at"]):
        apply_outcome(
            replay,
            record["provider"],
            record["success"],
            now=_parse_time(record["at"]) or _utcnow(),
            app=record["app"],
            run_id=record["run_id"]
            or f"legacy:{record['at'][:10]}",
        )
    for provider, entry in list(state["providers"].items()):
        fresh = replay["providers"].get(provider)
        if fresh is None:
            entry["consecutive_failures"] = 0
            entry["failure_apps"] = []
            entry["opened_at"] = None
            entry["last_failure_at"] = None
        else:
            entry["consecutive_failures"] = fresh["consecutive_failures"]
            entry["failure_apps"] = fresh["failure_apps"]
            entry["opened_at"] = fresh["opened_at"]
            entry["last_failure_at"] = fresh["last_failure_at"]
            entry["last_outcome_at"] = (
                fresh["last_outcome_at"] or entry["last_outcome_at"]
            )
        if (
            entry["total_failures"] == 0
            and entry["total_successes"] == 0
            and entry["opened_at"] is None
        ):
            del state["providers"][provider]
    for app, app_entry in list(state["apps"].items()):
        per_provider = app_entry.get("providers", {})
        for provider, entry in list(per_provider.items()):
            fresh = (
                replay["apps"].get(app, {}).get("providers", {}).get(provider)
            )
            if fresh is None:
                entry["consecutive_failures"] = 0
                entry["opened_at"] = None
                entry["failure_runs"] = []
                entry["last_failure_at"] = None
            else:
                entry["consecutive_failures"] = fresh["consecutive_failures"]
                entry["opened_at"] = fresh["opened_at"]
                entry["failure_runs"] = fresh["failure_runs"]
                entry["last_failure_at"] = fresh["last_failure_at"]
                if fresh["last_success_at"]:
                    entry["last_success_at"] = fresh["last_success_at"]
            if (
                entry["failures"] == 0
                and entry["successes"] == 0
                and entry["gate_rejections"] == 0
                and entry["infra_failures"] == 0
                and entry["cache_hits"] == 0
            ):
                del per_provider[provider]
        if not per_provider:
            del state["apps"][app]
    logging.warning(
        "🧹 Removed %d phantom provider failure record(s) for "
        "never-attempted providers (PDCA P-03 migration)",
        len(phantom_keys),
    )
    return len(phantom_keys)
