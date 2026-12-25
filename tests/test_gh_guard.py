"""Guard (D-1/C8-02, extended R2-D-3): no test may invoke a real
`gh` binary, under the unittest runner too.

``tests/conftest.py`` guards pytest runs in-process, but the CI gate
runs ``python3 -m unittest discover tests -t .`` only, where
conftest.py is never loaded.  This module therefore re-runs test
subsets in a subprocess with a logging `gh` shim first on PATH, and
asserts the subsets pass and the shim recorded zero invocations.

Two layers:

- ``test_named_harnesses_spawn_no_real_gh`` — the three harnesses
  named in audit order D-1 (f2 remediation, i2 release state, and
  the CreateReleaseTests class of the workflow-scripts tests).
  Before the D-1 fixes this subset took ~136s and spawned `gh` 27
  times; after the fixes it runs in a few seconds with zero spawns.

- ``test_risk_surface_spawns_no_real_gh`` — discovery-wide over the
  incident class (R2-D-3).  The f2/i2 incidents happened because a
  harness mocked *some* entry points of a production module that
  shells out to `gh`, while another entry point ran the real binary.
  The risk surface is therefore every test module that imports a
  gh-shelling production module (or create_release, which drives
  draft_release).  The set is computed by AST-scanning all test
  files, so a new test file joins the guard automatically when it
  imports a covered module.  The selected modules (~500 tests) run
  in a single subprocess in well under the 60s guard budget.
"""

from __future__ import annotations

import ast
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TESTS_DIR = ROOT / "tests"

_SUBSETS = (
    ("-p", "test_f2_remediation.py"),
    ("-p", "test_i2_release_state.py"),
    ("-p", "test_build_workflow_scripts.py", "-k", "CreateReleaseTests"),
)

# Production modules that spawn the `gh` CLI (directly, or — for
# create_release — by driving draft_release), as importable names.
_GH_SHELLING_MODULES = {
    "scripts.api_count_report",
    "scripts.backup_cache_drafts",
    "scripts.check_dispatch_quota",
    "scripts.check_slot_guard",
    "scripts.housekeeping_slot_guard",
    "scripts.draft_release",
    "scripts.create_release",
    "scripts.close_resolved_build_issues",
    "scripts.dispatch_build",
    "scripts.download_all_tools",
    "scripts.report_build_failure",
    "scripts.report_tool_download_failures",
    "scripts.scheduled_run_watch",
    "scripts.summarize_run_outcomes",
    "scripts.tripwire_monitor",
    "src.apk_cache",
    "src.patch_bundle_cache",
}

# Registered modules whose gh usage is indirect (no "gh" argv
# literal of their own): create_release shells out exclusively by
# driving draft_release.  R3-D-1: every OTHER registered module must
# be detectable by the production scan below, and every detected
# module must be registered -- the list can no longer drift by hand.
_INDIRECT_GH_MODULES = {"scripts.create_release"}


def _module_name_for(path: Path) -> str:
    relative = path.relative_to(ROOT)
    return ".".join(relative.with_suffix("").parts)


def _module_string_constants(tree: ast.Module) -> dict[str, set[str]]:
    """Module-level names bound to string constants (R4-D-2).

    Simple constant propagation: only direct module-level
    assignments (``_GH = "gh"``, ``_GH: str = "gh"``) of string
    constants are resolved.  Anything more dynamic stays undetected
    by design; the pytest-side conftest guard is form-independent
    and remains the backstop there.
    """
    constants: dict[str, set[str]] = {}
    for node in tree.body:
        value: ast.expr | None = None
        targets: list[ast.expr] = []
        if isinstance(node, ast.Assign):
            value, targets = node.value, list(node.targets)
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            value, targets = node.value, [node.target]
        if not isinstance(value, ast.Constant) or not isinstance(value.value, str):
            continue
        for target in targets:
            if isinstance(target, ast.Name):
                constants.setdefault(target.id, set()).add(value.value)
    return constants


def _file_spawns_gh(path: Path) -> bool:
    """True when the file builds a command argv containing ``gh``.

    AST-based: a string constant ``"gh"`` appearing as an element of
    a list/tuple literal is an argv construction (``["gh", ...]``,
    also when later extended via ``["gh"] + args``).  Prose mentions
    of gh in comments/docstrings are not list elements and do not
    count.  An element that is a Name bound at module level to the
    string constant ``"gh"`` (``_GH = "gh"``; ``[_GH, ...]``) counts
    too — simple constant propagation, closing the R4-D-2 blind
    spot where the constant form escaped the registry scan.
    """
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except (OSError, SyntaxError):
        return False
    constants = _module_string_constants(tree)
    for node in ast.walk(tree):
        if isinstance(node, (ast.List, ast.Tuple)):
            for element in node.elts:
                if isinstance(element, ast.Constant) and element.value == "gh":
                    return True
                if (
                    isinstance(element, ast.Name)
                    and "gh" in constants.get(element.id, set())
                ):
                    return True
    return False


def _scan_gh_shelling_modules() -> set[str]:
    """All production modules under src/ and scripts/ spawning gh."""
    detected: set[str] = set()
    for directory in (ROOT / "src", ROOT / "scripts"):
        for path in sorted(directory.rglob("*.py")):
            if "__pycache__" in path.parts:
                continue
            if _file_spawns_gh(path):
                detected.add(_module_name_for(path))
    return detected


def _imported_modules(path: Path) -> set[str]:
    """All module names a file imports, via AST (multi-line safe)."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                imported.add(node.module)
                # `from scripts import draft_release` imports the
                # submodule scripts.draft_release.
                for alias in node.names:
                    imported.add(f"{node.module}.{alias.name}")
    return imported


def _risk_surface_modules() -> list[str]:
    """Test module names importing any gh-shelling production module."""
    selected: list[str] = []
    for path in sorted(TESTS_DIR.glob("test_*.py")):
        if path.name == Path(__file__).name:
            continue  # the guard does not guard itself
        imported = _imported_modules(path)
        if imported & _GH_SHELLING_MODULES:
            selected.append(f"tests.{path.stem}")
    return selected


def _run_under_shim(arguments: list[str]) -> tuple[subprocess.CompletedProcess, str]:
    """Run a unittest invocation with a recording `gh` shim on PATH.

    Returns the completed process and the recorded shim calls.
    """
    with tempfile.TemporaryDirectory() as directory:
        shim_dir = Path(directory) / "shim"
        shim_dir.mkdir()
        log = Path(directory) / "gh-calls.log"
        shim = shim_dir / "gh"
        shim.write_text(
            "#!/bin/sh\n"
            f'echo "gh $@" >> "{log}"\n'
            "exit 1\n",
            encoding="utf-8",
        )
        shim.chmod(0o755)
        env = dict(os.environ)
        env["PATH"] = f"{shim_dir}{os.pathsep}{env.get('PATH', '')}"
        completed = subprocess.run(
            [sys.executable, "-m", "unittest", *arguments],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
        )
        calls = log.read_text(encoding="utf-8") if log.exists() else ""
    return completed, calls


class GhScanConstantPropagationTests(unittest.TestCase):
    """R4-D-2 self-tests: the registry scan sees constant-form gh.

    Auditor D's probe #5 showed ``_GH = "gh"`` + ``[_GH, ...]``
    escaping detection while the literal form was caught.  These
    fixtures pin the extended scan's behaviour in both directions.
    """

    def _spawns(self, source: str) -> bool:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "probe_module.py"
            path.write_text(source, encoding="utf-8")
            return _file_spawns_gh(path)

    def test_literal_gh_argv_detected(self) -> None:
        self.assertTrue(
            self._spawns(
                "import subprocess\n"
                "subprocess.run(['gh', 'issue', 'list'])\n"
            )
        )

    def test_module_constant_gh_argv_detected(self) -> None:
        self.assertTrue(
            self._spawns(
                "import subprocess\n"
                "_GH = 'gh'\n"
                "subprocess.run([_GH, 'issue', 'list'])\n"
            )
        )

    def test_annotated_module_constant_gh_argv_detected(self) -> None:
        self.assertTrue(
            self._spawns(
                "import subprocess\n"
                "_GH: str = 'gh'\n"
                "subprocess.run([_GH, 'issue', 'list'])\n"
            )
        )

    def test_non_gh_constant_not_detected(self) -> None:
        self.assertFalse(
            self._spawns(
                "import subprocess\n"
                "_GIT = 'git'\n"
                "subprocess.run([_GIT, 'status'])\n"
            )
        )

    def test_function_local_binding_not_module_constant(self) -> None:
        # Only module-level bindings are propagated; a function-local
        # name is out of the scan's documented scope.
        self.assertFalse(
            self._spawns(
                "import subprocess\n"
                "def run():\n"
                "    gh = 'gh'\n"
                "    subprocess.run([gh, 'issue', 'list'])\n"
            )
        )

    def test_prose_mention_not_detected(self) -> None:
        self.assertFalse(
            self._spawns('"""Talks about the gh CLI in prose."""\nVALUE = 1\n')
        )


class NoRealGhGuardTests(unittest.TestCase):
    def test_gh_module_registry_is_complete(self) -> None:
        # R3-D-1 meta-test: scan ALL production code for gh argv
        # constructions.  A module that starts shelling to gh must
        # be registered in _GH_SHELLING_MODULES (so the risk-surface
        # selection above covers tests importing it), and a
        # registered module must either be detectable or be a
        # documented indirect user -- otherwise the hand-maintained
        # list silently drifts away from reality again.
        detected = _scan_gh_shelling_modules()
        unregistered = detected - _GH_SHELLING_MODULES
        self.assertEqual(
            unregistered,
            set(),
            "production modules spawn `gh` but are not registered "
            f"in _GH_SHELLING_MODULES: {sorted(unregistered)}",
        )
        stale = _GH_SHELLING_MODULES - detected - _INDIRECT_GH_MODULES
        self.assertEqual(
            stale,
            set(),
            "registered gh modules are neither detectable in "
            "production code nor documented as indirect: "
            f"{sorted(stale)}",
        )
        # The scan must find the known surface; an empty scan would
        # disarm this test.
        self.assertGreaterEqual(len(detected), 8)

    def test_named_harnesses_spawn_no_real_gh(self) -> None:
        for subset in _SUBSETS:
            completed, calls = _run_under_shim(
                ["discover", "-s", "tests", *subset]
            )
            self.assertEqual(
                completed.returncode,
                0,
                f"subset {subset} failed:\n"
                f"{completed.stdout}\n{completed.stderr}",
            )
            self.assertEqual(
                calls,
                "",
                "tests spawned the real `gh` binary:\n" + calls,
            )

    def test_risk_surface_spawns_no_real_gh(self) -> None:
        modules = _risk_surface_modules()
        # The scan must actually cover the incident surface; an
        # empty or shrinking selection would disarm the guard.
        self.assertGreaterEqual(
            len(modules),
            20,
            f"risk-surface scan selected only {len(modules)} modules: "
            f"{modules}",
        )
        completed, calls = _run_under_shim(modules)
        self.assertEqual(
            completed.returncode,
            0,
            f"risk-surface run failed:\n"
            f"{completed.stdout}\n{completed.stderr}",
        )
        self.assertEqual(
            calls,
            "",
            "tests spawned the real `gh` binary:\n" + calls,
        )


if __name__ == "__main__":
    unittest.main()
