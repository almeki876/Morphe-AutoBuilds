#!/usr/bin/env python3
"""Fold per-leg signer observation deltas into the committed registry.

Reaudit-2 P-05: each download leg records its signer observations
as ``signer-observations-delta.json`` (see src/apk_identity.py),
which rides the leg-meta bundle into the create-release job under
``signer-observations/<app>-<source>/``.  Every leg starts from the
same committed registry, so legs cannot commit it themselves; this
step folds the deltas into ``signer-observations.json`` once, and
the persist snapshot/commit publishes the result.  Without this
transport the first observation of every concrete provider was
discarded with the leg runner and the TOFU change check could
never fire.

Folding re-derives each decision against the evolving registry
(``record_signer_observation``), in deterministic path order: a
first observation is recorded, a conflicting later delta becomes a
``change`` record and never overwrites the recorded signer, and a
provider change alone is recorded, not rejected.  Unlike the VT
usage ledger this is gate evidence, not telemetry: a malformed
delta raises instead of being skipped, so a lost observation is
loud rather than silent.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.resume_forbidden_tags import (  # noqa: E402
    ResumeForbiddenTagError,
    assert_tag_may_fold,
)
from src.apk_identity import record_signer_observation  # noqa: E402

REGISTRY = Path("signer-observations.json")
DELTA_DIR = Path("signer-observations")


def _load_events(path: Path) -> list[dict]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise ValueError(f"signer delta {path} is unreadable: {error}") from error
    if not isinstance(payload, list):
        raise ValueError(f"signer delta {path} is not a JSON list")
    events: list[dict] = []
    for item in payload:
        if not isinstance(item, dict):
            raise ValueError(f"signer delta {path} holds a non-object event")
        app = str(item.get("app") or "").strip()
        provider = str(item.get("provider") or "").strip()
        signers = item.get("signer_sha256")
        if isinstance(signers, str):
            signers = [signers]
        if (
            not app
            or not provider
            or not isinstance(signers, list)
            or not signers
            or not all(isinstance(value, str) and value.strip() for value in signers)
        ):
            raise ValueError(
                f"signer delta {path} holds a malformed event: {item!r}"
            )
        events.append(
            {
                "app": app,
                "provider": provider,
                "signer_sha256": [str(value) for value in signers],
                "date": str(item.get("date") or "").strip() or None,
            }
        )
    return events


def _event_fingerprint(event: dict, fold_tag: str = "") -> str:
    import hashlib

    canonical = json.dumps(
        {
            "app": event["app"],
            "provider": event["provider"],
            "signer_sha256": sorted(event["signer_sha256"]),
            "date": event["date"] or "",
            "fold_tag": fold_tag,
        },
        sort_keys=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def aggregate(
    delta_dir: Path = DELTA_DIR,
    registry: Path = REGISTRY,
    fold_tag: str | None = None,
) -> int:
    """Fold every delta under ``delta_dir``; return events folded.

    Idempotence is per event: the registry carries a
    ``fold_history`` of event fingerprints.  A re-run / resume
    re-dispatch folds only events history has not recorded, so
    the same tag with a genuinely new observation still lands,
    and a zero-event fold stamps nothing.  All deltas are
    validated before any fold, and the fold lands atomically
    via a temp copy, so a malformed delta cannot leave a
    partial fold that a re-run would double-count.
    """
    if fold_tag is None:
        fold_tag = os.environ.get("RELEASE_TAG", "").strip()
    # Recovered tags (2027-01-02 synthetic-delta recovery) must
    # never fold again: the original per-leg deltas would land
    # a second time under non-matching idempotence keys.
    assert_tag_may_fold(fold_tag, "aggregate_signer_observations")
    if not delta_dir.is_dir():
        print("No signer observation deltas collected; registry untouched.")
        return 0
    # Validate everything before folding anything.
    events: list[dict] = []
    for path in sorted(delta_dir.rglob("*.json")):
        events.extend(_load_events(path))
    payload: dict = {}
    if registry.is_file():
        try:
            loaded = json.loads(registry.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            raise ValueError(
                f"signer registry {registry} is unreadable: {error}"
            ) from error
        if isinstance(loaded, dict):
            payload = loaded
    history = payload.get("fold_history")
    if not isinstance(history, list):
        history = []
    recorded = {
        str(record.get("fp") or "")
        if isinstance(record, dict)
        else str(record)
        for record in history
    }
    pending: list[dict] = []
    seen: set[str] = set()
    for event in events:
        fingerprint = _event_fingerprint(event, fold_tag)
        if fingerprint in recorded or fingerprint in seen:
            continue
        seen.add(fingerprint)
        pending.append(event)
    if pending and not fold_tag:
        raise ValueError(
            "RELEASE_TAG is unset but signer observation deltas "
            "exist; refusing to fold without a fold tag "
            "(fail-closed gate evidence)."
        )
    if not pending:
        print(
            "No un-folded signer observation deltas; registry "
            "untouched (idempotent re-run)."
        )
        return 0
    # The fold must not re-emit deltas into this job's workspace.
    os.environ.pop("MORPHE_SIGNER_DELTA_PATH", None)
    temporary = registry.with_name(registry.name + ".fold-tmp")
    if registry.is_file():
        temporary.write_text(
            registry.read_text(encoding="utf-8"), encoding="utf-8"
        )
    elif temporary.exists():
        temporary.unlink()
    folded = 0
    try:
        for event in pending:
            decision = record_signer_observation(
                event["app"],
                event["provider"],
                event["signer_sha256"],
                path=temporary,
                today=event["date"],
            )
            folded += 1
            print(
                f"Signer observation folded: app={decision.app_name} "
                f"provider={decision.provider} action={decision.action}"
            )
        updated = json.loads(temporary.read_text(encoding="utf-8"))
        updated["fold_history"] = (
            list(history)
            + [
                {"tag": fold_tag, "fp": fingerprint}
                for fingerprint in sorted(seen)
            ]
        )[-2000:]
        if fold_tag:
            updated["last_fold_tag"] = fold_tag
        temporary.write_text(
            json.dumps(updated, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        temporary.replace(registry)
    except BaseException:
        if temporary.exists():
            temporary.unlink()
        raise
    return folded

def main() -> int:
    try:
        aggregate()
    except (ValueError, ResumeForbiddenTagError) as error:
        print(f"::error::{error}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
