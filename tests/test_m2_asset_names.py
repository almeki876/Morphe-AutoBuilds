"""M2-B remediation tests: AO2-X-03 (canonical stored-name model) and
AO2-X-06 (asset-list cross-check fails closed).

AO2-X-03: the stored-name rule is ``re.sub(r"[^A-Za-z0-9._+-]", ".",
name)`` — ``+`` is PRESERVED (the repo's own published catalog shows
``%2B`` only in the URL form).  The function lives in exactly one
place, ``scripts/draft_release.py``; ``check_release_assets`` and
``prepare_release_assets`` import it, and the import works both as a
plain script (``python3 scripts/<name>.py`` from the repo root) and as
a package import (``scripts.<name>``) even though scripts/ has no
``__init__.py``.

AO2-X-06: ``list_asset_names`` retries the paginated cross-check
(3 attempts with backoff) and, if it stays unavailable, fails closed
when the ``gh release view`` listing could be truncated (>= 100
assets, the GraphQL first:100 cap); below 100 the view is complete by
construction, so warn-and-use-view stays.
"""

from __future__ import annotations

import io
import re
import subprocess
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock
from urllib.parse import quote

from scripts import check_release_assets, draft_release, prepare_release_assets

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]


def _reference_stored_name(name: str) -> str:
    """Independent reference for the stored-name rule (AO2-X-03)."""
    return re.sub(r"[^A-Za-z0-9._+-]", ".", name)


class CanonicalStoredNameTests(unittest.TestCase):
    def test_single_canonical_function(self) -> None:
        # The other two modules must not carry their own copy: they
        # re-export the one function from draft_release.
        self.assertIs(
            check_release_assets.github_asset_name,
            draft_release.github_asset_name,
        )
        self.assertIs(
            prepare_release_assets.github_asset_name,
            draft_release.github_asset_name,
        )

    def test_plus_preserved_against_reference(self) -> None:
        corpus = [
            "app-arm64-v8a-src-v2.0+1.apk",
            "app-v1.0+beta.apk",
            "app+1.0.apk",
            "a+b.apk",
            "a b.apk",
            "discord-arm64-v8a-venus-v351.11 - Stable.apk",
            "app-v1.0 (beta).apk",
            "app-v1.0-日本語ビルド.apk",
            "app_v1.2~rc1#3.apk",
            "plain-name_1.0.apk",
        ]
        modules = (draft_release, prepare_release_assets, check_release_assets)
        for name in corpus:
            for module in modules:
                self.assertEqual(
                    module.github_asset_name(name),
                    _reference_stored_name(name),
                    f"{module.__name__}.github_asset_name({name!r})",
                )

    def test_space_and_plus_are_distinct_stored_names(self) -> None:
        # The false B3 collision, corrected: these never collide.
        self.assertEqual(draft_release.github_asset_name("a b.apk"), "a.b.apk")
        self.assertEqual(draft_release.github_asset_name("a+b.apk"), "a+b.apk")
        self.assertNotEqual(
            draft_release.github_asset_name("a b.apk"),
            draft_release.github_asset_name("a+b.apk"),
        )

    def test_url_form_encodes_plus_but_is_not_the_stored_form(self) -> None:
        # Namespace (3): the URL form percent-encodes '+' -> '%2B'
        # and is never stored back into the comparison form.
        stored = draft_release.github_asset_name("app-v2.0+1.apk")
        self.assertEqual(stored, "app-v2.0+1.apk")
        self.assertEqual(quote(stored, safe=""), "app-v2.0%2B1.apk")
        self.assertNotEqual(quote(stored, safe=""), stored)


class PlainScriptImportTests(unittest.TestCase):
    """Both invocation styles work for the two plain scripts."""

    def _run(self, argv: list[str], *, cwd: Path) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, *argv],
            cwd=cwd,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_package_import_style(self) -> None:
        # `scripts.<name>` as imported by tests.
        for module in ("check_release_assets", "prepare_release_assets"):
            result = self._run(
                [
                    "-c",
                    f"from scripts.{module} import github_asset_name; "
                    "print(github_asset_name('a+b.apk'))",
                ],
                cwd=REPOSITORY_ROOT,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), "a+b.apk")

    def test_plain_module_import_style(self) -> None:
        # scripts/ on sys.path with no `scripts` package visible:
        # the `from scripts.draft_release import ...` attempt must
        # fail over to `from draft_release import ...`.
        for module in ("check_release_assets", "prepare_release_assets"):
            result = self._run(
                [
                    "-c",
                    f"import {module}; "
                    f"print({module}.github_asset_name('a+b.apk'))",
                ],
                cwd=REPOSITORY_ROOT / "scripts",
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), "a+b.apk")

    def test_plain_script_execution(self) -> None:
        # The exact commands build.yml runs from the repo root.
        # prepare exits 0 on an empty tree; check fails only on the
        # missing GITHUB_OUTPUT, never on the import.
        result = self._run(
            ["scripts/prepare_release_assets.py"], cwd=REPOSITORY_ROOT
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self._run(
            ["scripts/check_release_assets.py"], cwd=REPOSITORY_ROOT
        )
        self.assertNotIn("ImportError", result.stderr)
        self.assertNotIn("ModuleNotFoundError", result.stderr)


class ListAssetNamesCrossCheckTests(unittest.TestCase):
    """AO2-X-06: retry, then fail closed iff truncation is possible."""

    def _view_info(self, names: list[str]) -> dict:
        return {"isDraft": True, "assets": [{"name": name} for name in names]}

    def _run_list(
        self, view_names: list[str], paginated_side_effect: object
    ) -> tuple[list[str], mock.Mock, mock.Mock]:
        def to_rows(value):
            if isinstance(value, list):
                return [
                    {"id": i, "name": name, "digest": "",
                     "state": "uploaded", "size": 1}
                    for i, name in enumerate(value)
                ]
            return value

        if isinstance(paginated_side_effect, list):
            paginated_side_effect = [
                to_rows(item) for item in paginated_side_effect
            ]
        paginated = mock.Mock(side_effect=paginated_side_effect)
        with (
            mock.patch.object(
                draft_release, "release_info",
                return_value=self._view_info(view_names),
            ),
            mock.patch.object(
                draft_release, "_paginated_asset_table", paginated
            ),
            mock.patch.object(draft_release.time, "sleep") as sleep,
        ):
            return draft_release.list_asset_names("t", "o/r"), paginated, sleep

    def test_transient_failure_then_success(self) -> None:
        names, paginated, sleep = self._run_list(
            ["a.apk"],
            [
                draft_release.ReleaseInfoError("transient"),
                ["a.apk"],
            ],
        )
        self.assertEqual(names, ["a.apk"])
        self.assertEqual(paginated.call_count, 2)
        sleep.assert_called_once_with(5)

    def test_persistent_failure_below_limit_warns_and_uses_view(self) -> None:
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            names, paginated, sleep = self._run_list(
                ["a.apk", "b.apk"],
                draft_release.ReleaseInfoError("down"),
            )
        self.assertEqual(names, ["a.apk", "b.apk"])
        self.assertEqual(paginated.call_count, draft_release.ASSET_LIST_ATTEMPTS)
        self.assertEqual(
            sleep.call_args_list, [mock.call(5), mock.call(10)]
        )
        self.assertIn("::warning::", stdout.getvalue())
        self.assertIn("cross-check unavailable", stdout.getvalue())

    def test_persistent_failure_at_limit_raises(self) -> None:
        view_names = [f"asset-{index:03d}.apk" for index in range(100)]
        with self.assertRaises(draft_release.ReleaseInfoError) as ctx:
            self._run_list(
                view_names, draft_release.ReleaseInfoError("down")
            )
        self.assertIn("100", str(ctx.exception))
        self.assertIn("truncated", str(ctx.exception))

    def test_boundary_99_warns_100_raises(self) -> None:
        for count, raises in ((99, False), (100, True)):
            with self.subTest(count=count):
                view_names = [f"asset-{index:03d}.apk" for index in range(count)]
                paginated = mock.Mock(
                    side_effect=draft_release.ReleaseInfoError("down")
                )
                with (
                    mock.patch.object(
                        draft_release, "release_info",
                        return_value=self._view_info(view_names),
                    ),
                    mock.patch.object(
                        draft_release, "_paginated_asset_table", paginated
                    ),
                    mock.patch.object(draft_release.time, "sleep"),
                    redirect_stdout(io.StringIO()),
                ):
                    if raises:
                        with self.assertRaises(draft_release.ReleaseInfoError):
                            draft_release.list_asset_names("t", "o/r")
                    else:
                        self.assertEqual(
                            draft_release.list_asset_names("t", "o/r"),
                            view_names,
                        )
                self.assertEqual(
                    paginated.call_count, draft_release.ASSET_LIST_ATTEMPTS
                )


class StarterAssetTests(unittest.TestCase):
    """2026-12-11 back run 48674028296: a rate-limited APK upload
    left a "starter" asset record; collect listed it, tried to
    download bytes that do not exist, and the VirusTotal tail (and
    with it the whole release) failed.  Starter records are missing
    legs, not collectable assets, and finalization deletes them."""

    def test_view_starter_asset_is_excluded(self) -> None:
        info = {
            "isDraft": True,
            "assets": [
                {"name": "a.apk", "state": "uploaded"},
                {"name": "photoshop-mix.apk", "state": "starter"},
                {"name": "b.apk"},
            ],
        }
        with (
            mock.patch.object(
                draft_release, "release_info", return_value=info
            ),
            mock.patch.object(
                draft_release, "_paginated_asset_table",
                return_value=[
                    {"id": 1, "name": "a.apk", "digest": "",
                     "state": "uploaded", "size": 1},
                    {"id": 2, "name": "b.apk", "digest": "",
                     "state": "uploaded", "size": 1},
                    {"id": 3, "name": "photoshop-mix.apk", "digest": "",
                     "state": "starter", "size": 0},
                ],
            ),
            redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(
                draft_release.list_asset_names("t", "o/r"),
                ["a.apk", "b.apk"],
            )

    def test_paginated_listing_selects_uploaded_only(self) -> None:
        result = subprocess.CompletedProcess(
            args=[], returncode=0,
            stdout="1\ta.apk\t\tuploaded\t3\n"
                   "2\tphotoshop-mix.apk\t\tstarter\t0\n",
            stderr="",
        )
        with (
            mock.patch.object(
                draft_release, "_release_id", return_value="42"
            ),
            mock.patch.object(
                draft_release, "run_readonly", return_value=result
            ) as run_readonly,
        ):
            self.assertEqual(
                draft_release._paginated_asset_names("t", "o/r"),
                ["a.apk"],
            )
        # State travels in the one table listing; the uploaded-only
        # filter applies in Python (starter row above excluded).
        jq = run_readonly.call_args[0][0][-1]
        self.assertIn(".state", jq)

    def test_remove_incomplete_assets_deletes_starters(self) -> None:
        with (
            mock.patch.object(
                draft_release, "list_incomplete_asset_names",
                return_value=["photoshop-mix.apk"],
            ),
            mock.patch.object(
                draft_release, "delete_assets",
                return_value=["photoshop-mix.apk"],
            ) as delete_assets,
        ):
            self.assertEqual(
                draft_release.remove_incomplete_assets("t", "o/r"),
                ["photoshop-mix.apk"],
            )
        delete_assets.assert_called_once_with(
            "t", "o/r", ["photoshop-mix.apk"]
        )


if __name__ == "__main__":
    unittest.main()
