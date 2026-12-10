"""Redact stdin to stdout for workflow ``run:`` blocks (FC-L-04).

Inline workflow steps that compose ``::error::`` / ``::warning::``
annotations from log-derived text cannot import the ``src``
package (some run in no-deps jobs, others after untrusted code has
executed in the workspace).  This tiny stdlib-only filter loads
``src/redaction.py`` by path -- the same pattern as
``scripts/report_build_failure.py`` -- so a step can pipe its
annotation text through the shared redactor::

    printf '%s' "$summary" | python3 .pristine/scripts/redact_text.py

Usage as a library is deliberately not offered; import
``src.redaction`` directly from Python code instead.
"""

from __future__ import annotations

import sys
from pathlib import Path


def _load_redact_secrets():
    import importlib.util

    path = Path(__file__).resolve().parent.parent / "src" / "redaction.py"
    spec = importlib.util.spec_from_file_location("_morphe_redaction", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.redact_secrets


def main() -> int:
    sys.stdout.write(_load_redact_secrets()(sys.stdin.read()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
