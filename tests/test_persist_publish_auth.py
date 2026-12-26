"""Persist publish leg: git auth + concurrent-merge sentinel.

Run 48704819352 (2026-12-11): Persist Successful Upstream State
failed after publication.  The checkout uses
persist-credentials: false (AC-08) and save_successful_state.py
pushed bare, so git died with "could not read Username"; the
retry loop mislabelled that permanent auth failure as main
advancing and burned all 5 attempts.  The same log showed
concurrent-change warnings naming '<object object ...>' for
newly recorded sources, because each absent-key lookup minted
its own sentinel object.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import os
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]


def _load():
    spec = importlib.util.spec_from_file_location(
        "save_successful_state", ROOT / "scripts" / "save_successful_state.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class PersistPublishAuthTest(unittest.TestCase):
    def test_push_and_fetch_carry_env_credential_helper(self):
        module = _load()
        with mock.patch.dict(os.environ, {"GITHUB_TOKEN": "secret-value"}, clear=False):
            os.environ.pop("GH_TOKEN", None)
            for verb in ("push", "fetch"):
                command = module._git_command((verb, "origin", "main"))
                joined = " ".join(command)
                self.assertIn("credential.helper=", joined)
                self.assertIn("password=$GITHUB_TOKEN", joined)
                self.assertNotIn("secret-value", joined)

    def test_local_git_and_tokenless_network_stay_bare(self):
        module = _load()
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(module._git_command(("status",)), ["git", "status"])
            self.assertEqual(
                module._git_command(("push", "origin", "main")),
                ["git", "push", "origin", "main"],
            )

    def test_auth_error_detection(self):
        module = _load()
        self.assertTrue(
            module._is_git_auth_error(
                "fatal: could not read Username for 'https://github.com'"
            )
        )
        self.assertFalse(
            module._is_git_auth_error("! [rejected] HEAD -> main (non-fast-forward)")
        )

    def test_bare_403_is_transient_not_permanent_auth_failure(self):
        # Run 51959119358 (2026-12-26): fetch with the same token
        # succeeded and sibling jobs pushed to main minutes
        # before/after, but this job's push returned a one-off 403.
        # Classifying it permanent stranded the whole state advance
        # (panta v1.10.2 stayed unrecorded); it must be retried.
        module = _load()
        self.assertFalse(
            module._is_git_auth_error(
                "fatal: unable to access "
                "'https://github.com/almeki876/Morphe-AutoBuilds/': "
                "The requested URL returned error: 403"
            )
        )

    def test_new_key_is_not_a_concurrent_change(self):
        module = _load()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            merged = module._merge_concurrent_state(
                baseline={}, desired={"v4n1x": "v1.6.0"}, fresh={}
            )
        self.assertEqual(merged, {"v4n1x": "v1.6.0"})
        self.assertNotIn("changed concurrently", out.getvalue())

    def test_remote_deletion_warning_names_absent(self):
        module = _load()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            module._merge_concurrent_state(
                baseline={"docbt": "v1.9.0"},
                desired={"docbt": "v1.10.0"},
                fresh={},
            )
        self.assertIn("<absent>", out.getvalue())
        self.assertNotIn("object object", out.getvalue())


if __name__ == "__main__":
    unittest.main()
