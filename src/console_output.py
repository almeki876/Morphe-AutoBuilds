"""Console output that cannot turn successful work into an encoding failure."""

from __future__ import annotations

import sys
from typing import Any


def neutralize_workflow_commands(text: str) -> str:
    """Make external output unable to emit GitHub workflow commands.

    Lines from child processes and provider responses are untrusted:
    a line starting with ``::`` would otherwise be interpreted by
    the runner as a workflow command (masking, annotations, output
    or env injection via the legacy command syntax).  Prefixing a
    zero-width-free marker keeps the text readable in the log while
    taking it out of command position.  Our own deliberate
    ``::warning::`` lines must NOT pass through here.
    """
    lines = []
    for line in str(text).splitlines(keepends=True):
        stripped = line.lstrip(" \t")
        if stripped.startswith("::"):
            indent = line[: len(line) - len(stripped)]
            line = f"{indent}[external] {stripped}"
        lines.append(line)
    return "".join(lines)


def safe_print_external(value: Any = "", *, flush: bool = False) -> None:
    """Print untrusted (child/provider) output with commands neutralized."""
    safe_print(neutralize_workflow_commands(str(value)), flush=flush)


def safe_print(value: Any = "", *, flush: bool = False) -> None:
    """Print through the active console, replacing unsupported glyphs if needed."""

    text = str(value)
    try:
        print(text, flush=flush)
    except UnicodeEncodeError:
        encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
        safe_text = text.encode(encoding, errors="replace").decode(encoding)
        print(safe_text, flush=flush)
