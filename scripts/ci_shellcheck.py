#!/usr/bin/env python3
"""ShellCheck every inline ``run:`` block in the workflows.

PDCA P-45: actionlint ran with ``-shellcheck=`` (disabled) because
of pre-existing info/style debt, so all 77 inline shell blocks were
unchecked -- quoting, expansion and exit-code mistakes surfaced
only at run time.  Measured 2026-12-15 with ShellCheck 0.11.0:
0 error and 0 warning findings across all blocks (12 info notes,
mostly SC2016 on intentional single-quoted ``$`` text).  This
script extracts every ``run:`` block (single- and multi-line),
replaces ``${{ ... }}`` expressions with a placeholder word, and
gates on warning severity and above.  Info notes are reported in
the count but do not fail the gate.

A missing shellcheck binary is a hard failure, not a silent skip:
the gate must never report green for work it did not do.  The
GitHub ubuntu-24.04 runner image ships shellcheck.
"""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW_DIR = ROOT / ".github" / "workflows"
EXPRESSION = re.compile(r"\$\{\{.*?\}\}", re.DOTALL)


def extract_blocks(workflow_dir: Path = WORKFLOW_DIR) -> list[tuple[str, str]]:
    """(label, shell script) for every inline run block."""
    import yaml

    blocks: list[tuple[str, str]] = []
    for path in sorted(workflow_dir.glob("*.yml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        for job_name, job in (data.get("jobs") or {}).items():
            for index, step in enumerate((job or {}).get("steps") or []):
                run = (step or {}).get("run")
                if not run or not str(run).strip():
                    continue
                label = (
                    f"{path.name}:{job_name}:"
                    f"{step.get('name') or index}"
                )
                script = EXPRESSION.sub("GH_EXPR", str(run))
                blocks.append((label, script))
    return blocks


def check_blocks(
    blocks: list[tuple[str, str]],
    shellcheck: str,
    severity: str = "warning",
) -> tuple[int, str]:
    """Run shellcheck over the blocks; return (exit_code, output)."""
    with tempfile.TemporaryDirectory(prefix="ci-shellcheck-") as tmp:
        files = []
        for index, (label, script) in enumerate(blocks):
            path = Path(tmp) / f"block-{index:03d}.sh"
            path.write_text(
                f"#!/bin/bash\n# {label}\n{script}\n", encoding="utf-8"
            )
            files.append(str(path))
        result = subprocess.run(
            [shellcheck, "-f", "gcc", f"--severity={severity}", *files],
            check=False, capture_output=True, text=True, timeout=300,
        )
    output = (result.stdout or "") + (result.stderr or "")
    return result.returncode, output.strip()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--shellcheck", default=None,
        help="shellcheck binary (default: from PATH)",
    )
    parser.add_argument(
        "--severity", default="warning",
        choices=("error", "warning", "info", "style"),
    )
    args = parser.parse_args(argv)
    binary = args.shellcheck or shutil.which("shellcheck")
    if not binary:
        print(
            "::error::shellcheck binary not found; refusing to "
            "report the inline-shell gate as green (PDCA P-45).",
            file=sys.stderr,
        )
        return 2
    blocks = extract_blocks()
    code, output = check_blocks(blocks, binary, args.severity)
    print(
        f"shellcheck: {len(blocks)} inline run block(s) checked "
        f"at severity>={args.severity}"
    )
    if output:
        print(output)
    if code:
        print(
            "::error::ShellCheck findings at warning severity or "
            "above in inline workflow shell (PDCA P-45).",
            file=sys.stderr,
        )
    return code


if __name__ == "__main__":
    raise SystemExit(main())
