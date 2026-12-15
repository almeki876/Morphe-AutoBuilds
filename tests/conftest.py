"""Pytest-wide fixtures: deterministic environment + real-`gh` guard.

D-3 (ambient environment): several production code paths branch on
CI/workflow environment variables (``GITHUB_ACTIONS`` switches on the
publish leg of save_successful_state; ``EXPECTED_MATRIX`` feeds the
release gate; ...).  When
those variables leak in from the shell that launched pytest, test
*behavior* — and, measurably, suite wall time (~22%) — depends on the
ambient environment.  The fixture below clears the ambient set for
every test; tests that exercise a variable set it explicitly with
``mock.patch.dict`` as they already do.

D-1 (real `gh` guard): no test may spawn the real `gh` binary.  Real
invocations make live GitHub API calls against throwaway repository
names and, through draft_release's retry loop, burn real sleeps
(5s + 10s per failed listing).  The guard wraps ``subprocess.run`` /
``subprocess.Popen`` and raises if argv[0] is `gh`.  Tests that mock
``subprocess.run`` themselves (the established pattern) replace the
guard for their duration, which is fine: a mocked `gh` is not a real
invocation.  The unittest-side equivalent for the CI gate is
``tests/test_gh_guard.py``, which re-runs the historically offending
harnesses under a logging `gh` shim.

The unittest-side equivalent of the environment fixture below is
``tests/__init__.py``, which clears the same ambient set at package
import (R2-D-2).
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

_AMBIENT_VARS = (
    # GitHub Actions-provided variables.
    "GITHUB_ACTIONS",
    "GITHUB_ENV",
    "GITHUB_EVENT_PATH",
    "GITHUB_OUTPUT",
    "GITHUB_PATH",
    "GITHUB_REPOSITORY",
    "GITHUB_RUN_ID",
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


@pytest.fixture(scope="session", autouse=True)
def _tree_guard():
    """R7-D-6: fail the session if any test wrote into the tree.

    Mirrors ``tests/test_zz_tree_guard.py`` (the unittest-side guard)
    using the import-time snapshot from ``tests/__init__.py``; this
    fixture also fires when a subset of tests is selected and the zz
    module is not collected.
    """
    from tests import TREE_SNAPSHOT, tree_files

    yield
    current = tree_files()
    assert current == TREE_SNAPSHOT, (
        "test run changed the working tree: "
        f"added={sorted(current - TREE_SNAPSHOT)}, "
        f"removed={sorted(TREE_SNAPSHOT - current)}"
    )


@pytest.fixture(autouse=True)
def _pinned_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in _AMBIENT_VARS:
        monkeypatch.delenv(name, raising=False)


def _argv0(command: object) -> str:
    if isinstance(command, (list, tuple)) and command:
        return Path(str(command[0])).name
    if isinstance(command, str):
        parts = command.split()
        return Path(parts[0]).name if parts else ""
    return ""


@pytest.fixture(autouse=True)
def _no_real_gh(monkeypatch: pytest.MonkeyPatch) -> None:
    real_run = subprocess.run
    real_popen = subprocess.Popen

    def _reject(command: object) -> None:
        raise AssertionError(
            "test spawned the real `gh` binary "
            f"({command!r}); mock the gh-facing function instead "
            "(see tests/test_w1a_finalization.py for the pattern)"
        )

    def guarded_run(command, *args, **kwargs):  # type: ignore[no-untyped-def]
        if _argv0(command) in {"gh", "gh.exe"}:
            _reject(command)
        return real_run(command, *args, **kwargs)

    class GuardedPopen(real_popen):  # type: ignore[valid-type,misc]
        def __init__(self, command, *args, **kwargs):  # type: ignore[no-untyped-def]
            if _argv0(command) in {"gh", "gh.exe"}:
                _reject(command)
            super().__init__(command, *args, **kwargs)

    monkeypatch.setattr(subprocess, "run", guarded_run)
    monkeypatch.setattr(subprocess, "Popen", GuardedPopen)
