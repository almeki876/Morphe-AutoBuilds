"""Test package bootstrap: pin the ambient environment (R2-D-2).

Several production code paths branch on CI/workflow environment
variables (``FINAL_VT_SCAN`` is a tri-state gate input in
create_release; ``GITHUB_ACTIONS`` switches on publish/report legs;
``EXPECTED_MATRIX`` feeds the release selection; ...).  Under pytest,
``tests/conftest.py`` clears those variables per test — but the CI
gate runs ``python3 -m unittest discover tests``, where conftest.py
is never loaded, so the ambient shell decided test outcomes: with
``FINAL_VT_SCAN=true`` exported, ten create-release tests failed
because the code under test suddenly demanded a final-scan report
the harnesses never staged.

This module is the unittest-side equivalent of the conftest fixture.
The gate runs discovery as ``python3 -m unittest discover tests
-t .``: the ``-t .`` makes discovery import the tests as the
``tests`` package, so this ``__init__`` executes before any test
module and clearing the same ambient set here pins the environment
for the whole discovery run.  (A bare ``discover tests`` loads the
modules top-level and never imports this package — which is why the
gate command carries ``-t .``.)  Tests that exercise a variable set
it explicitly with ``mock.patch.dict``, as they already do.
"""

from __future__ import annotations

import os
from pathlib import Path

_AMBIENT_VARS = (
    # GitHub Actions-provided variables.
    "GITHUB_ACTIONS",
    "GITHUB_ENV",
    "GITHUB_EVENT_PATH",
    "GITHUB_OUTPUT",
    "GITHUB_PATH",
    "GITHUB_REPOSITORY",
    "GITHUB_RUN_ID",
    "GITHUB_SERVER_URL",
    "GITHUB_STEP_SUMMARY",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    # Workflow inputs / cross-job state the code branches on.
    "EXPECTED_MATRIX",
    "FINAL_VT_SCAN",
    "MATRIX",
    "RELEASE_TAG",
    "RESOLVED_SOURCES",
    "RUN_URL",
    "SOURCE_TAGS_JSON",
)

for _name in _AMBIENT_VARS:
    os.environ.pop(_name, None)


# R7-D-10 (structural network block): R7-D-1 showed that a test can
# silently depend on the live network and stay green for months.
# Mocking discipline alone did not prevent it, so the suite now
# refuses outbound connections at the socket layer: any Python-level
# connect to a non-loopback address raises immediately.  (Clients
# implemented in C extensions — curl_cffi — bypass the Python socket
# layer; the complementary structural check is the periodic
# no-network suite run under ``unshare -n``.)
import socket as _socket

_REAL_CONNECT = _socket.socket.connect
_REAL_CONNECT_EX = _socket.socket.connect_ex
_REAL_CREATE_CONNECTION = _socket.create_connection


def _is_local(address: object) -> bool:
    # Non-tuple addresses (AF_UNIX paths) are local by construction.
    if not isinstance(address, tuple) or not address:
        return True
    host = address[0]
    if not isinstance(host, str):
        return True
    return host == "localhost" or host == "::1" or host.startswith("127.")


def _guarded_connect(self, address):  # type: ignore[no-untyped-def]
    if not _is_local(address):
        raise AssertionError(
            f"test attempted a real network connection to {address!r}; "
            "mock the network-facing function instead"
        )
    return _REAL_CONNECT(self, address)


def _guarded_connect_ex(self, address):  # type: ignore[no-untyped-def]
    if not _is_local(address):
        raise AssertionError(
            f"test attempted a real network connection to {address!r}; "
            "mock the network-facing function instead"
        )
    return _REAL_CONNECT_EX(self, address)


def _guarded_create_connection(address, *args, **kwargs):  # type: ignore[no-untyped-def]
    if not _is_local(address):
        raise AssertionError(
            f"test attempted a real network connection to {address!r}; "
            "mock the network-facing function instead"
        )
    return _REAL_CREATE_CONNECTION(address, *args, **kwargs)


_socket.socket.connect = _guarded_connect  # type: ignore[method-assign]
_socket.socket.connect_ex = _guarded_connect_ex  # type: ignore[method-assign]
_socket.create_connection = _guarded_create_connection


# R7-D-6 (tree-cleanliness snapshot): the suite must not write into
# the working tree.  Two staging locations historically leaked —
# ``base-apk-cache-out/`` (the default CACHE_DIR) and CWD-level
# ``cached-*`` copies from cache restores — growing by a couple
# of files per run.  (HQ-POL: the glob covers every suffix, not just
# ``.apk`` — a ``cached-hqtest-v1.2.3.bin`` restore byproduct leaked
# past the old ``cached-*.apk`` glob.)  This snapshot is taken at package import, i.e.
# before any test module runs; ``tests/test_zz_tree_guard.py``
# compares the live set against it at the end of the run.  The
# pytest-side equivalent is the session fixture in
# ``tests/conftest.py``.
_REPO_ROOT = Path(__file__).resolve().parent.parent


def tree_files() -> frozenset[str]:
    found: set[str] = set()
    cache_out = _REPO_ROOT / "base-apk-cache-out"
    if cache_out.is_dir():
        for path in cache_out.rglob("*"):
            if path.is_file():
                found.add(path.relative_to(_REPO_ROOT).as_posix())
    for path in _REPO_ROOT.glob("cached-*"):
        if path.is_file():
            found.add(path.name)
    return frozenset(found)


TREE_SNAPSHOT = tree_files()
