"""R7-D-6 guard: the suite must leave the working tree unchanged.

Named ``zz`` so unittest discovery (alphabetical) runs it after the
rest of the suite; under pytest the session fixture in
``tests/conftest.py`` provides the same guarantee regardless of
selection.  The snapshot (``tests.TREE_SNAPSHOT``) is taken at
package import, before any test runs, and covers the two staging
locations that historically leaked: ``base-apk-cache-out/`` and
CWD-level ``cached-*.apk`` files.
"""

import unittest

from tests import TREE_SNAPSHOT, tree_files


class TreeGuardTests(unittest.TestCase):
    def test_suite_did_not_write_into_the_tree(self) -> None:
        current = tree_files()
        self.assertEqual(
            current,
            TREE_SNAPSHOT,
            "test run changed the working tree: "
            f"added={sorted(current - TREE_SNAPSHOT)}, "
            f"removed={sorted(TREE_SNAPSHOT - current)}",
        )


if __name__ == "__main__":
    unittest.main()
