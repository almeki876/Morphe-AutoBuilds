"""Atomic file writes shared by the status/report producers (fsync, HQ-L-12)."""
from __future__ import annotations
import os
from pathlib import Path

def _fsync_file(path: Path) -> None:
    try:
        fd = os.open(path, os.O_RDONLY)
        try: os.fsync(fd)
        finally: os.close(fd)
    except OSError: pass

def _fsync_dir(path: Path) -> None:
    try:
        fd = os.open(path.parent, os.O_RDONLY)
        try: os.fsync(fd)
        finally: os.close(fd)
    except OSError: pass

def write_text_atomic(path: Path, text: str, *, encoding: str = "utf-8") -> None:
    path = Path(path)
    temporary = path.with_name(f".{path.name}.part")
    temporary.write_text(text, encoding=encoding)
    _fsync_file(temporary)
    temporary.replace(path)
    _fsync_dir(path)

def write_bytes_atomic(path: Path, data: bytes) -> None:
    path = Path(path)
    temporary = path.with_name(f".{path.name}.part")
    temporary.write_bytes(data)
    _fsync_file(temporary)
    temporary.replace(path)
    _fsync_dir(path)
