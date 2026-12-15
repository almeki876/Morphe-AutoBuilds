#!/usr/bin/env python3
"""Report-only line coverage for the fast-gate subset (PDCA P-44).

There was no coverage measurement at all, so "untested path" could
only be argued from import references.  Adding coverage.py would
mean a new hash-pinned dependency through the two-route pinning
procedure; this script instead measures with the standard library
only (``sys.settrace``), which is enough to rank modules by
unexecuted lines.  It is measurement only: it never fails the
build on a threshold.  It does fail if the tests themselves fail,
so a red subset cannot hide behind a coverage report.

The denominator is the set of statement line numbers from the AST
of each ``src/`` / ``scripts/`` module; the numerator is the set of
lines the tracer saw execute while running the fast-gate subset
(``scripts/ci_fast_gate.py``).  Numbers are therefore a lower
bound for the full suite and are labelled as such.
"""

from __future__ import annotations

import argparse
import ast
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.ci_fast_gate import FAST_GATE_MODULES  # noqa: E402

MEASURED_DIRS = ("src", "scripts")


def statement_lines(path: Path) -> set[int]:
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"))
    except (OSError, SyntaxError):
        return set()
    lines: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.stmt):
            lines.add(node.lineno)
    return lines


def measured_files(root: Path = ROOT) -> dict[Path, set[int]]:
    files: dict[Path, set[int]] = {}
    for dirname in MEASURED_DIRS:
        for path in sorted((root / dirname).rglob("*.py")):
            lines = statement_lines(path)
            if lines:
                files[path.resolve()] = lines
    return files


def run_with_coverage(modules=FAST_GATE_MODULES, root: Path = ROOT):
    """Run the modules under settrace; return (result, per-file)."""
    denominators = measured_files(root)
    executed: dict[Path, set[int]] = {path: set() for path in denominators}

    def tracer(frame, event, _arg):
        # Only trace measured files; returning None for everything
        # else keeps settrace overhead off the stdlib/test code.
        path = Path(frame.f_code.co_filename).resolve()
        bucket = executed.get(path)
        if bucket is None:
            return None
        if event == "line":
            bucket.add(frame.f_lineno)
        return tracer

    loader = unittest.TestLoader()
    suite = unittest.TestSuite(
        loader.loadTestsFromName(name) for name in modules
    )
    sys.settrace(tracer)
    try:
        result = unittest.TextTestRunner(verbosity=1).run(suite)
    finally:
        sys.settrace(None)
    per_file = {}
    for path, lines in denominators.items():
        hit = lines & executed[path]
        per_file[path] = (len(hit), len(lines))
    return result, per_file


def render(per_file: dict[Path, tuple[int, int]], root: Path = ROOT) -> str:
    total_hit = sum(hit for hit, _ in per_file.values())
    total_lines = sum(lines for _, lines in per_file.values())
    percent = (100.0 * total_hit / total_lines) if total_lines else 0.0
    rows = [
        "coverage (fast-gate subset, lower bound for the full suite): "
        f"{total_hit}/{total_lines} statement lines "
        f"({percent:.1f}%) across {len(per_file)} modules"
    ]
    worst = sorted(
        per_file.items(),
        key=lambda item: (
            item[1][0] / item[1][1] if item[1][1] else 1.0
        ),
    )[:15]
    rows.append("least-covered modules under the subset:")
    for path, (hit, lines) in worst:
        rel = path.relative_to(root.resolve()).as_posix()
        pct = 100.0 * hit / lines if lines else 0.0
        rows.append(f"- {rel}: {hit}/{lines} ({pct:.1f}%)")
    return "\n".join(rows)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--modules", nargs="*", default=None,
        help="test modules to run (default: fast-gate subset)",
    )
    args = parser.parse_args(argv)
    result, per_file = run_with_coverage(
        tuple(args.modules) if args.modules else FAST_GATE_MODULES
    )
    print(render(per_file))
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
