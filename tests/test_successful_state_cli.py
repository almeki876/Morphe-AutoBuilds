import ast
import subprocess
import sys
import unittest
from pathlib import Path


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]


class SuccessfulStateCliTests(unittest.TestCase):
    def test_close_resolved_issues_direct_script_can_import_repository_packages(self) -> None:
        """Match build.yml's direct invocation without entering the GitHub API path."""
        result = subprocess.run(
            [sys.executable, "scripts/close_resolved_build_issues.py", "--help"],
            cwd=REPOSITORY_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--directory", result.stdout)

    def test_save_successful_state_direct_script_bootstraps_repository_root(self) -> None:
        """Regression coverage for the lazy scripts.* import used during publication."""
        probe = (
            "import runpy, sys; "
            "from pathlib import Path; "
            "root = str(Path.cwd()); "
            "scripts_dir = str(Path.cwd() / 'scripts'); "
            "sys.path[:] = [scripts_dir] + [p for p in sys.path if p not in ('', root, scripts_dir)]; "
            "runpy.run_path('scripts/save_successful_state.py', run_name='successful_state_probe'); "
            "from scripts.generate_direct_download_md import render; "
            "print('successful-state-package-imports-ok')"
        )
        result = subprocess.run(
            [sys.executable, "-c", probe],
            cwd=REPOSITORY_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("successful-state-package-imports-ok", result.stdout)


    def test_no_definitions_after_main_guard(self) -> None:
        """2026-12-11 targeted run 48699819142: _monotonic_key and
        prefer_complete_entry were defined AFTER the __main__ guard,
        so running as a script called main() before they existed
        (NameError in Persist Successful Upstream State).  Importing
        the module defined them, so import-based tests missed it.
        Pin the layout: no def/class after the guard, and the two
        helpers main() relies on defined before it."""
        tree = ast.parse(
            (REPOSITORY_ROOT / "scripts" / "save_successful_state.py")
            .read_text(encoding="utf-8")
        )
        guard_index = None
        for index, node in enumerate(tree.body):
            if isinstance(node, ast.If) and "__main__" in ast.dump(node.test):
                guard_index = index
                break
        self.assertIsNotNone(guard_index, "no __main__ guard found")
        after = [
            node.name
            for node in tree.body[guard_index + 1:]
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        ]
        self.assertEqual(after, [], f"definitions after __main__ guard: {after}")
        before = {
            node.name
            for node in tree.body[:guard_index]
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        self.assertIn("_monotonic_key", before)
        self.assertIn("prefer_complete_entry", before)


if __name__ == "__main__":
    unittest.main()
