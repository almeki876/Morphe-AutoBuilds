"""Test package bootstrap: pin the ambient environment (R2-D-2).

Several production code paths branch on CI/workflow environment
variables (``GITHUB_ACTIONS`` switches on publish/report legs;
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
    # PDCA P-72: a rerun (attempt 2+) must not change outcomes;
    # VT-gate fixtures pinned to attempt "1" went red on reruns
    # because the ambient attempt leaked through.
    "GITHUB_RUN_ATTEMPT",
    "GITHUB_WORKFLOW",
    "GITHUB_JOB",
    "GITHUB_REF",
    "GITHUB_SHA",
    "GITHUB_SERVER_URL",
    "GITHUB_STEP_SUMMARY",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    # Workflow inputs / cross-job state the code branches on.
    "EXPECTED_MATRIX",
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


class NetworkGuardError(BaseException):
    """A test tried to reach the real network.

    BaseException (not Exception) on purpose: production retry
    loops catch Exception and would otherwise turn the guard into
    minutes of retry sleeps (PDCA P-46, found in
    test_run_build_gates which silently depended on live
    apkcombo/aptoide/uptodown requests failing).
    """


def _guarded_connect(self, address):  # type: ignore[no-untyped-def]
    if not _is_local(address):
        raise NetworkGuardError(
            f"test attempted a real network connection to {address!r}; "
            "mock the network-facing function instead"
        )
    return _REAL_CONNECT(self, address)


def _guarded_connect_ex(self, address):  # type: ignore[no-untyped-def]
    if not _is_local(address):
        raise NetworkGuardError(
            f"test attempted a real network connection to {address!r}; "
            "mock the network-facing function instead"
        )
    return _REAL_CONNECT_EX(self, address)


def _guarded_create_connection(address, *args, **kwargs):  # type: ignore[no-untyped-def]
    if not _is_local(address):
        raise NetworkGuardError(
            f"test attempted a real network connection to {address!r}; "
            "mock the network-facing function instead"
        )
    return _REAL_CREATE_CONNECTION(address, *args, **kwargs)


_socket.socket.connect = _guarded_connect  # type: ignore[method-assign]
_socket.socket.connect_ex = _guarded_connect_ex  # type: ignore[method-assign]
_socket.create_connection = _guarded_create_connection

# PDCA P-46: curl_cffi is a C extension and bypasses the socket
# guard above, so a test could reach the live network through it
# and stay green.  Wrap its request entry points with the same
# loopback-only rule.  Production modules do
# ``from curl_cffi import requests`` after this package is
# imported, so patching the shared ``requests`` module's Session
# class covers them.  The complementary no-network run under
# ``sudo unshare -n`` is wired into Repository Validation.
def _guard_curl_cffi() -> None:
    try:
        from curl_cffi import requests as _curl_requests
    except Exception:
        return
    from urllib.parse import urlparse as _urlparse

    def _check_url(url: object) -> None:
        host = _urlparse(str(url)).hostname or ""
        if not (
            host == "localhost" or host == "::1"
            or host.startswith("127.")
        ):
            raise NetworkGuardError(
                f"test attempted a real network connection via "
                f"curl_cffi to {url!r}; mock the network-facing "
                "function instead"
            )

    _real_request = _curl_requests.Session.request

    def _guarded_request(self, method, url, *args, **kwargs):  # type: ignore[no-untyped-def]
        _check_url(url)
        return _real_request(self, method, url, *args, **kwargs)

    _curl_requests.Session.request = _guarded_request  # type: ignore[method-assign]
    if hasattr(_curl_requests, "AsyncSession"):
        _real_arequest = _curl_requests.AsyncSession.request

        async def _guarded_arequest(self, method, url, *args, **kwargs):  # type: ignore[no-untyped-def]
            _check_url(url)
            return await _real_arequest(
                self, method, url, *args, **kwargs
            )

        _curl_requests.AsyncSession.request = _guarded_arequest  # type: ignore[method-assign]


_guard_curl_cffi()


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
    # PDCA P-81: the guard used to watch only the two historical
    # staging locations, not the tree its name promises.  Add every
    # path git reports as modified or untracked; the snapshot is
    # taken before any test runs, so pre-existing local changes
    # cancel out and only suite-caused writes are caught.
    try:
        import subprocess as _subprocess

        result = _subprocess.run(
            ["git", "-C", str(_REPO_ROOT), "status", "--porcelain",
             "--untracked-files=all"],
            check=False, capture_output=True, text=True, timeout=60,
        )
        if result.returncode == 0:
            for line in result.stdout.splitlines():
                if len(line) < 4:
                    continue
                path = line[3:].strip().strip('"')
                if " -> " in path:
                    path = path.split(" -> ", 1)[1]
                if path and not path.startswith("base-apk-cache-out/"):
                    found.add(f"git:{line[:2]}:{path}")
    except Exception:
        pass
    return frozenset(found)


TREE_SNAPSHOT = tree_files()
