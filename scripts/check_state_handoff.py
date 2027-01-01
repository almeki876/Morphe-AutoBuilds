#!/usr/bin/env python3
"""Fail when a committed-state handoff delta did not land.

2027-01-01: the create-release job folded +46 VT requests and 10
signer first-observations, handed both files to the persist job
via persist-inputs, and both commit paths then silently lost
them (rebase without --autostash; reset --hard wiping the
unpacked copies).  Persist reported "State already current".

This guard runs in the persist job after the state-saving steps:
whenever the persist-inputs snapshot carries ledger counts or
signer observations that the working tree no longer contains,
the handoff was lost and the job must fail loudly instead of
reporting the state as current.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

LEDGER = Path("virustotal-api-usage.json")
SIGNER = Path("signer-observations.json")
SNAPSHOT_DIR = Path("persist-inputs")


def _load(path: Path) -> dict | None:
    if not path.is_file():
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise RuntimeError(f"{path} is unreadable: {error}") from error
    if not isinstance(payload, dict):
        raise RuntimeError(f"{path} is not a JSON object")
    return payload


def _ledger_counts(payload: dict | None) -> dict[tuple[str, str], int]:
    counts: dict[tuple[str, str], int] = {}
    if not payload:
        return counts
    days = payload.get("days")
    if not isinstance(days, dict):
        return counts
    for day, entry in days.items():
        if not isinstance(entry, dict):
            continue
        by_source = entry.get("by_source")
        if not isinstance(by_source, dict):
            continue
        for source, count in by_source.items():
            if isinstance(count, int) and not isinstance(count, bool):
                counts[(str(day), str(source))] = count
    return counts


def check_handoff(
    snapshot_dir: Path = SNAPSHOT_DIR,
    ledger: Path = LEDGER,
    signer: Path = SIGNER,
    release_tag: str | None = None,
) -> list[str]:
    """Return loss descriptions; empty means the handoff landed."""
    losses: list[str] = []
    if (snapshot_dir / "build-results").is_dir():
        for name in (ledger.name, signer.name):
            if not (snapshot_dir / name).is_file():
                losses.append(
                    f"{name}: persist-inputs snapshot is missing "
                    "the committed-state file while build-results "
                    "is present; the handoff copy was lost"
                )
    snapshot_payload = _load(snapshot_dir / ledger.name) or {}
    current_payload = _load(ledger) or {}
    snapshot_ledger = _ledger_counts(snapshot_payload)
    current_ledger = _ledger_counts(current_payload)
    # History判定, not counts: a concurrent run can push the
    # current count past the snapshot while this run's delta is
    # lost (snapshot 52, current 56 from another run).
    snap_tag = snapshot_payload.get("last_fold_tag")
    snap_history = snapshot_payload.get("fold_history")
    # Only this run's fold is judged: an older tag whose records
    # the cap pruned is not a loss.
    if release_tag and snap_tag != release_tag:
        snap_tag = None
    if snap_tag and isinstance(snap_history, list):
        current_history = {
            json.dumps(record, sort_keys=True)
            for record in (current_payload.get("fold_history") or [])
            if isinstance(record, dict)
        }
        missing = [
            record
            for record in snap_history
            if isinstance(record, dict)
            and record.get("tag") == snap_tag
            and json.dumps(record, sort_keys=True)
            not in current_history
        ]
        if missing:
            losses.append(
                f"ledger fold_history: {len(missing)} record(s) "
                f"for tag {snap_tag} are missing in the working "
                "tree; this run's VT delta did not land"
            )
    # Every snapshot day inside the 31-day retention window is
    # checked (a scan delta can be yesterday's while recovery
    # recorded today); days older than that may have been pruned
    # from main's ledger, which is not a handoff loss.
    import datetime

    newest_day = max(
        [day for day, _ in snapshot_ledger]
        + [day for day, _ in current_ledger],
        default=None,
    )
    cutoff = None
    if newest_day is not None:
        try:
            cutoff = (
                datetime.date.fromisoformat(newest_day)
                - datetime.timedelta(days=30)
            ).isoformat()
        except ValueError:
            cutoff = None
    for key, count in sorted(snapshot_ledger.items()):
        if cutoff is not None and key[0] < cutoff:
            continue
        if current_ledger.get(key, 0) < count:
            losses.append(
                f"VT usage ledger {key}: snapshot has {count}, "
                f"working tree has {current_ledger.get(key, 0)}"
            )
    snapshot_signer = _load(snapshot_dir / signer.name) or {}
    current_signer = _load(signer) or {}
    snap_signer_tag = snapshot_signer.get("last_fold_tag")
    snap_signer_history = snapshot_signer.get("fold_history")
    if (
        isinstance(snap_signer_history, list)
        and snap_signer_history
        and (not release_tag or snap_signer_tag == release_tag)
    ):
        # Only this run's {tag, fp} records are judged; legacy
        # bare-fingerprint records carry no tag and their cap
        # pruning is not a loss.
        judge_tag = release_tag or snap_signer_tag
        current_signer_history = {
            json.dumps(record, sort_keys=True)
            for record in (current_signer.get("fold_history") or [])
            if isinstance(record, dict)
        }
        missing_signer = [
            record
            for record in snap_signer_history
            if isinstance(record, dict)
            and record.get("tag") == judge_tag
            and json.dumps(record, sort_keys=True)
            not in current_signer_history
        ]
        if missing_signer:
            losses.append(
                f"signer fold_history: {len(missing_signer)} "
                "record(s) from the snapshot are missing in the "
                "working tree; this run's signer observations "
                "did not land"
            )
    snap_changes = snapshot_signer.get("changes")
    if isinstance(snap_changes, list) and snap_changes:
        current_changes = current_signer.get("changes")
        if not isinstance(current_changes, list):
            current_changes = []
        missing_changes = [
            record for record in snap_changes
            if record not in current_changes
        ]
        if missing_changes:
            losses.append(
                f"signer changes: {len(missing_changes)} "
                "SIGNER_CHANGE record(s) from the snapshot are "
                "missing in the working tree"
            )
    snap_apps = snapshot_signer.get("apps")
    current_apps = current_signer.get("apps")
    if isinstance(snap_apps, dict):
        if not isinstance(current_apps, dict):
            current_apps = {}
        for app, snap_entry in sorted(snap_apps.items()):
            if not isinstance(snap_entry, dict):
                continue
            snap_providers = snap_entry.get("providers")
            if not isinstance(snap_providers, dict):
                continue
            current_entry = current_apps.get(app)
            current_providers = (
                current_entry.get("providers")
                if isinstance(current_entry, dict)
                else {}
            )
            if not isinstance(current_providers, dict):
                current_providers = {}
            for provider, snap_record in sorted(snap_providers.items()):
                if not isinstance(snap_record, dict):
                    continue
                current_record = current_providers.get(provider)
                if not isinstance(current_record, dict):
                    current_record = {}
                snap_obs = snap_record.get("observations")
                current_obs = current_record.get("observations")
                if isinstance(snap_obs, bool):
                    snap_obs = None
                if isinstance(current_obs, bool):
                    current_obs = None
                if isinstance(snap_obs, int) and (
                    not isinstance(current_obs, int)
                    or current_obs < snap_obs
                ):
                    losses.append(
                        f"signer observations {app}/{provider}: "
                        f"snapshot has {snap_obs}, working tree has "
                        f"{current_obs if isinstance(current_obs, int) else 0}"
                    )
                snap_signers = snap_record.get("signer_sha256")
                if isinstance(snap_signers, str):
                    snap_signers = [snap_signers]
                current_signers = current_record.get("signer_sha256")
                if isinstance(current_signers, str):
                    current_signers = [current_signers]
                missing = {
                    str(value)
                    for value in (snap_signers or [])
                    if isinstance(value, str)
                } - {
                    str(value)
                    for value in (current_signers or [])
                    if isinstance(value, str)
                }
                if missing:
                    losses.append(
                        f"signer registry {app}/{provider}: "
                        f"{len(missing)} signer(s) from the snapshot "
                        "are missing in the working tree"
                    )
    return losses


def main() -> int:
    losses = check_handoff(
        release_tag=os.environ.get("RELEASE_TAG", "").strip() or None
    )
    if losses:
        for loss in losses:
            print(f"::error::Committed-state handoff lost: {loss}")
        print(
            "::error::The create-release ledger/signer delta did "
            "not land; refusing to report the state as current."
        )
        return 1
    print("Committed-state handoff check passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
