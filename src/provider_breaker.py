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
from datetime import datetime, timedelta, timezone
from pathlib import Path

STATE_FILENAME = "provider-health-state.json"
OUTCOMES_DIRNAME = "provider-outcomes"
STATE_VERSION = 1

_state: dict | None = None
_outcomes: list[dict] = []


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
    return Path(os.getenv("PROVIDER_HEALTH_STATE_PATH", STATE_FILENAME))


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
    per_provider = app_entry.setdefault("providers", {})
    entry = per_provider.get(provider)
    if not isinstance(entry, dict):
        entry = {}
        per_provider[provider] = entry
    entry.setdefault("successes", 0)
    entry.setdefault("failures", 0)
    entry.setdefault("consecutive_failures", 0)
    entry.setdefault("gate_rejections", 0)
    entry.setdefault("opened_at", None)
    entry.setdefault("last_success_at", None)
    entry.setdefault("last_outcome_at", None)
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
        if not isinstance(entry, dict) or int(entry.get("successes", 0) or 0) <= 0:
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
    state.setdefault("version", STATE_VERSION)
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
    providers = state.setdefault("providers", {})
    entry = providers.get(provider)
    if not isinstance(entry, dict):
        entry = {}
        providers[provider] = entry
    entry.setdefault("consecutive_failures", 0)
    entry.setdefault("total_failures", 0)
    entry.setdefault("total_successes", 0)
    entry.setdefault("opened_at", None)
    entry.setdefault("last_outcome_at", None)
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
) -> dict:
    """Fold one attempt outcome into ``state`` (mutates and returns it).

    The global (provider-wide) entry is the safety net for genuine
    provider outages.  When ``app`` is known the outcome is ALSO
    folded into the per-(app, provider) counters that drive per-app
    ordering and per-app circuit filtering (HQ-PORD, FB-08).
    """
    moment = now or _utcnow()
    entry = _entry(state, provider)
    entry["last_outcome_at"] = moment.isoformat()
    if success:
        entry["total_successes"] = int(entry.get("total_successes", 0)) + 1
        entry["consecutive_failures"] = 0
        entry["opened_at"] = None
    else:
        entry["total_failures"] = int(entry.get("total_failures", 0)) + 1
        entry["consecutive_failures"] = int(entry.get("consecutive_failures", 0)) + 1
        if entry["consecutive_failures"] >= threshold():
            # Opens the circuit — or, for a failed half-open probe,
            # re-opens it for a fresh cooldown.
            entry["opened_at"] = moment.isoformat()
    if app:
        app_entry = _app_entry(state, app, provider)
        app_entry["last_outcome_at"] = moment.isoformat()
        if success:
            app_entry["successes"] = int(app_entry.get("successes", 0)) + 1
            app_entry["consecutive_failures"] = 0
            app_entry["opened_at"] = None
            app_entry["last_success_at"] = moment.isoformat()
        else:
            app_entry["failures"] = int(app_entry.get("failures", 0)) + 1
            app_entry["consecutive_failures"] = (
                int(app_entry.get("consecutive_failures", 0)) + 1
            )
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
        entry["gate_rejections"] = int(entry.get("gate_rejections", 0)) + 1


#: Causes for which a failure is NOT counted against the provider
#: (HQ-H-14): the bytes were rejected by our own identity gates --
#: the provider delivered *something*; counting our deterministic
#: rejection as a provider outage poisons the cross-run health state
#: and can circuit-open a healthy provider for every app.
SELF_INFLICTED_CAUSES = frozenset({"identity", "deterministic", "self"})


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
    if not success and cause in SELF_INFLICTED_CAUSES:
        record_gate_rejection(current_state(), app, provider)
        _outcomes.append(
            {
                "provider": provider,
                "success": False,
                "cause": cause,
                "at": _utcnow().isoformat(),
                "run_id": os.getenv("GITHUB_RUN_ID", ""),
                **({"app": app} if app else {}),
            }
        )
        return
    apply_outcome(current_state(), provider, success, app=app)
    _outcomes.append(
        {
            "provider": provider,
            "success": bool(success),
            "at": _utcnow().isoformat(),
            # Part of the record's stable identity (see outcome_key):
            # the run that produced the attempt.  Empty outside CI.
            "run_id": os.getenv("GITHUB_RUN_ID", ""),
            **({"app": app} if app else {}),
        }
    )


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
        if (
            not record.get("success")
            and record.get("cause") in SELF_INFLICTED_CAUSES
        ):
            # HQ-H-14: our own gates' rejection -- recorded for
            # visibility, never counted as a provider failure.
            record_gate_rejection(state, record_app, provider)
            applied[key] = str(record.get("at") or "")
            added.add(key)
            continue
        apply_outcome(
            state,
            provider,
            bool(record.get("success")),
            now=moment or _utcnow(),
            app=record_app,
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
