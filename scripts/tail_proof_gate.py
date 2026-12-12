#!/usr/bin/env python3
"""Tail-stage short proof gate (efficiency audit #2).

Rule (efficiency audit #2): a full run is not
recommended until a short targeted/tail proof run has succeeded
after the last change to the tail path (publish/collect/report
stages).  A full run is the expensive way to discover the tail is
broken; the proof run exercises the same tail in minutes.  And when
the same failure shape occurs twice in a row, re-running in the
same order is blocked -- the order/approach must change first.

Input JSON (file argument or stdin)::

    {
      "last_tail_change_at": "2026-12-12T10:00:00Z",
      "runs": [
        {"id": 1, "kind": "tail_proof", "conclusion": "success",
         "finished_at": "2026-12-12T10:20:00Z"},
        {"id": 2, "kind": "full", "conclusion": "failure",
         "finished_at": "2026-12-12T11:00:00Z",
         "failure_shape": "draft-collect-404"}
      ]
    }

``kind`` is ``tail_proof``/``targeted``/``short`` for proof runs and
``full`` for full runs.  Timestamps are ISO-8601 or epoch seconds.
The decision is pure (``decide``) and unit-tested; the CLI prints
the verdict as JSON and exits 0 when a full run may proceed, 2 when
the gate blocks it.  ``--self-check`` runs synthetic scenarios
through the real logic (fast; wired into Repository Validation).
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone

PROOF_KINDS = frozenset({"tail_proof", "targeted", "short"})


def _timestamp(value) -> float | None:
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str) and value.strip():
        text = value.strip().replace("Z", "+00:00")
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.timestamp()
    return None


def _runs(payload) -> list[dict]:
    if isinstance(payload, list):
        runs = payload
    elif isinstance(payload, dict):
        runs = payload.get("runs") or []
    else:
        runs = []
    records = [run for run in runs if isinstance(run, dict)]
    # Chronological order; untimestamped records keep input order
    # after timestamped ones (stable sort).
    return sorted(
        records,
        key=lambda run: (
            _timestamp(run.get("finished_at")) is None,
            _timestamp(run.get("finished_at")) or 0.0,
        ),
    )


def decide(payload) -> dict:
    """Pure gate decision: may a full run be recommended now?"""
    runs = _runs(payload)
    last_change = (
        _timestamp(payload.get("last_tail_change_at"))
        if isinstance(payload, dict)
        else None
    )

    # Same-shape failure twice in a row: change the order, do not
    # re-run the same shape a third time.
    if len(runs) >= 2:
        previous, latest = runs[-2], runs[-1]
        shape = str(latest.get("failure_shape") or "")
        if (
            shape
            and latest.get("conclusion") == "failure"
            and previous.get("conclusion") == "failure"
            and str(previous.get("failure_shape") or "") == shape
        ):
            return {
                "allowed": False,
                "reason": "same-shape-failure-twice",
                "detail": (
                    f"failure shape {shape!r} occurred twice in a "
                    "row; change the order/approach before re-running"
                ),
                "failure_shape": shape,
            }

    proof = None
    for run in runs:
        if (
            str(run.get("kind") or "") in PROOF_KINDS
            and run.get("conclusion") == "success"
        ):
            finished = _timestamp(run.get("finished_at"))
            if last_change is None or (
                finished is not None and finished > last_change
            ):
                proof = run
    if proof is None:
        return {
            "allowed": False,
            "reason": "no-tail-proof-after-last-tail-change",
            "detail": (
                "no short targeted/tail proof run succeeded after "
                "the last tail-path change; run the proof first"
            ),
        }
    return {
        "allowed": True,
        "reason": "tail-proof-succeeded",
        "detail": "a short proof run succeeded after the last "
        "tail-path change",
        "proof_run_id": proof.get("id"),
    }


def self_check() -> list[dict]:
    """Synthetic scenarios through the real gate; raises on drift."""
    change = "2026-12-12T10:00:00Z"
    scenarios = [
        (
            {"last_tail_change_at": change, "runs": []},
            False,
            "no-tail-proof-after-last-tail-change",
        ),
        (
            {
                "last_tail_change_at": change,
                "runs": [
                    {
                        "id": 1, "kind": "tail_proof",
                        "conclusion": "success",
                        "finished_at": "2026-12-12T09:00:00Z",
                    }
                ],
            },
            False,
            "no-tail-proof-after-last-tail-change",
        ),
        (
            {
                "last_tail_change_at": change,
                "runs": [
                    {
                        "id": 2, "kind": "tail_proof",
                        "conclusion": "success",
                        "finished_at": "2026-12-12T10:20:00Z",
                    }
                ],
            },
            True,
            "tail-proof-succeeded",
        ),
        (
            {
                "last_tail_change_at": change,
                "runs": [
                    {
                        "id": 3, "kind": "tail_proof",
                        "conclusion": "success",
                        "finished_at": "2026-12-12T10:20:00Z",
                    },
                    {
                        "id": 4, "kind": "full",
                        "conclusion": "failure",
                        "finished_at": "2026-12-12T11:00:00Z",
                        "failure_shape": "draft-collect-404",
                    },
                    {
                        "id": 5, "kind": "full",
                        "conclusion": "failure",
                        "finished_at": "2026-12-12T12:00:00Z",
                        "failure_shape": "draft-collect-404",
                    },
                ],
            },
            False,
            "same-shape-failure-twice",
        ),
    ]
    verdicts = []
    for payload, allowed, reason in scenarios:
        verdict = decide(payload)
        assert verdict["allowed"] is allowed, verdict
        assert verdict["reason"] == reason, verdict
        verdicts.append(verdict)
    return verdicts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "input", nargs="?", default="-",
        help="JSON input file (default: stdin)",
    )
    parser.add_argument(
        "--self-check", action="store_true",
        help="run synthetic scenarios through the gate and exit",
    )
    args = parser.parse_args(argv)
    if args.self_check:
        try:
            verdicts = self_check()
        except AssertionError as error:
            print(f"tail-proof gate self-check FAILED: {error}",
                  file=sys.stderr)
            return 1
        print(
            "tail-proof gate self-check proof: "
            f"{len(verdicts)} scenarios decided as specified "
            f"({', '.join(v['reason'] for v in verdicts)})"
        )
        return 0
    if args.input == "-":
        text = sys.stdin.read()
    else:
        with open(args.input, encoding="utf-8") as handle:
            text = handle.read()
    verdict = decide(json.loads(text))
    print(json.dumps(verdict, sort_keys=True))
    return 0 if verdict["allowed"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
