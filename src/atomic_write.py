"""Atomic file writes shared by the status/report producers.

A timeout kill mid-write used to leave a torn file that the
``always()`` upload then submitted as if it were a real result
(R7-B-10).  Every producer write goes through this helper: the
payload is written to a ``.<name>.part`` sibling in the same
directory and then moved over the destination with :meth:`os.replace`,
so the destination is either the old complete file or the new
complete file — never a partial one.  This is the same pattern the
repository already uses in ``scripts/save_successful_state.py``
(``_write_state``) and ``src/provenance.py`` (``_write_entries``),
factored out so the producers can share one implementation.
"""

from __future__ import annotations

from pathlib import Path


def write_text_atomic(
    path: Path, text: str, *, encoding: str = "utf-8"
) -> None:
    """Write ``text`` to ``path`` atomically (temp file + os.replace).

    The destination is left untouched if the temp write fails, and no
    ``.part`` file is left behind on success.
    """
    path = Path(path)
    temporary = path.with_name(f".{path.name}.part")
    temporary.write_text(text, encoding=encoding)
    temporary.replace(path)
