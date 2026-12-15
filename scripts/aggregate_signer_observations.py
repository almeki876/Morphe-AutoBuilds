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


def aggregate(
    delta_dir: Path = DELTA_DIR, registry: Path = REGISTRY
) -> int:
    """Fold every delta under ``delta_dir``; return events folded."""
    if not delta_dir.is_dir():
        print("No signer observation deltas collected; registry untouched.")
        return 0
    # The fold must not re-emit deltas into this job's workspace.
    os.environ.pop("MORPHE_SIGNER_DELTA_PATH", None)
    seen: set[tuple[str, str, tuple[str, ...], str]] = set()
    folded = 0
    for path in sorted(delta_dir.rglob("*.json")):
        for event in _load_events(path):
            key = (
                event["app"],
                event["provider"],
                tuple(sorted(event["signer_sha256"])),
                event["date"] or "",
            )
            if key in seen:
                # The same leg delta restored twice (artifact plus
                # draft fallback) must not double-count.
                continue
            seen.add(key)
            decision = record_signer_observation(
                event["app"],
                event["provider"],
                event["signer_sha256"],
                path=registry,
                today=event["date"],
            )
            folded += 1
            print(
                f"Signer observation folded: app={decision.app_name} "
                f"provider={decision.provider} action={decision.action}"
            )
    return folded


def main() -> int:
    try:
        aggregate()
    except ValueError as error:
        print(f"::error::{error}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
