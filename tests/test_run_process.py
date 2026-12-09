"""src/utils.py::run_process must preserve child-process failures.

A non-zero child used to be converted into a bare ``exit(1)``, which
destroyed the exit code and the command for every caller trying to
classify the failure (all CLI failures surfaced as "SystemExit: 1").
"""

import subprocess
import sys
import unittest

from src import utils


class RunProcessTests(unittest.TestCase):
    def test_nonzero_exit_raises_called_process_error(self) -> None:
        with self.assertRaises(subprocess.CalledProcessError) as caught:
            utils.run_process(
                [sys.executable, "-c", "import sys; sys.exit(3)"],
                silent=True,
            )
        self.assertEqual(caught.exception.returncode, 3)

    def test_successful_command_returns_output(self) -> None:
        output = utils.run_process(
            [sys.executable, "-c", "print('ok')"],
            capture=True,
            silent=True,
        )
        self.assertIn("ok", output)


if __name__ == "__main__":
    unittest.main()
