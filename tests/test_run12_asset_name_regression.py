"""Regression tests for run #12 (48218797581): GitHub asset-name sanitization.

Production facts (2026-12-09, commit dca03e6): the Discord build
succeeded and its summary said "Successful: 1", yet Create Integrated
Release failed at "Check if Any APKs Were Built" with "Total APKs
built: 0".  The build's version string is ``351.11 - Stable`` — with
spaces — so src named the signed APK
``discord-arm64-v8a-venus-v351.11 - Stable.apk`` and
record_build_status recorded exactly that name in ``output_apks`` /
``apk=`` lines.  GitHub, however, sanitizes release asset names on
upload (characters outside ``[A-Za-z0-9._+-]`` become dots; ``+`` is
preserved), so the
draft held the asset as ``discord-arm64-v8a-venus-v351.11.-.Stable.apk``.
Collect compared the sanitized asset name against the recorded spaced
name, found no owner, restored the APK under ``unattributed/``, and
prepare_release_assets then skipped it as unrecorded.

These fixtures reproduce the production shapes byte-for-byte: the
recorded names keep their spaces, the draft asset carries the
sanitized name.  Every test here fails against dca03e6 behavior.
"""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from scripts import check_release_assets, draft_release, prepare_release_assets

LOCAL_APK = "discord-arm64-v8a-venus-v351.11 - Stable.apk"
ASSET_APK = "discord-arm64-v8a-venus-v351.11.-.Stable.apk"

# Exactly what scripts/record_build_status.py writes for this build:
# fixed key=value fields, then the log tail in a heredoc section.
STATUS_TXT = (
    "app=discord\n"
    "source=venus\n"
    "source_name=Venus\n"
    "phase=Patch\n"
    "status=success\n"
    "run=https://github.com/OkiAir914/Morphe-AutoBuilds/actions/runs/48218797581\n"
    f"apk={LOCAL_APK}\n"
    "\n"
    "traceback_or_error_tail<<EOF\n"
    "some log line\n"
    "EOF\n"
)

# The enriched src build report record_build_status.py writes next to
# the status text (src/__main__._write_build_report's shape).
REPORT_JSON = {
    "app_name": "discord",
    "source": "venus",
    "patch_source": "Venus",
    "source_name": "Venus",
    "version": "351.11 - Stable",
    "status": "success",
    "lifecycle_status": "success_full",
    "applied_patches": [],
    "output_apks": [LOCAL_APK],
}

# apk-sources.json names the BASE apk the build consumed (never the
# signed output), as written by src into build-metadata/.
APK_SOURCES_JSON = json.dumps(
    [
        {
            "app_name": "discord",
            "patch_source": "venus",
            "filename": "discord-351011.apk",
        }
    ]
).encode()


class GithubAssetNameTests(unittest.TestCase):
    def test_run12_name_in_all_three_modules(self) -> None:
        for module in (draft_release, prepare_release_assets, check_release_assets):
            self.assertEqual(module.github_asset_name(LOCAL_APK), ASSET_APK)

    def test_sanitizers_agree_on_production_character_shapes(self) -> None:
        # RC-D B3 (corrected by AO2-X-03): the three copied sanitizers
        # were previously pinned for agreement by exactly one input
        # whose only special character was a space.  Production version
        # strings also contain "+", parens and non-ASCII characters.
        # "+" is PRESERVED in the stored name (the repo's own published
        # catalog shows `%2B` only in the URL form); parens and
        # non-ASCII characters sanitize to dots.  Every copy must agree
        # with the documented rule ([^A-Za-z0-9._+-] -> ".") on every
        # shape, or collect/prepare/check diverge again.
        import re

        def reference(name: str) -> str:
            return re.sub(r"[^A-Za-z0-9._+-]", ".", name)

        corpus = [
            LOCAL_APK,  # spaces and hyphens
            "app-arm64-v8a-src-v2.0+1.apk",  # "+" build suffix: preserved
            "app-v1.0+beta.apk",  # "+" mid-name: preserved
            "app+1.0.apk",  # "+" right after the slug: preserved
            "app-v1.0 (beta).apk",  # parentheses
            "app-v1.0-日本語ビルド.apk",  # non-ASCII
            "app_v1.2~rc1#3.apk",  # tilde / hash
            "plain-name_1.0.apk",  # nothing to sanitize
            "a b.apk",  # distinct from "a+b.apk" (see below)
            "a+b.apk",
        ]
        modules = (draft_release, prepare_release_assets, check_release_assets)
        for name in corpus:
            for module in modules:
                self.assertEqual(
                    module.github_asset_name(name),
                    reference(name),
                    f"{module.__name__}.github_asset_name({name!r})",
                )
        # AO2-X-03: "a b.apk" and "a+b.apk" are DISTINCT stored names
        # ("a.b.apk" vs "a+b.apk") — the old assertion that they
        # collide pinned a falsehood.  A rule change that merged them
        # would be a deliberate collision, not a silent one.
        self.assertEqual(draft_release.github_asset_name("a b.apk"), "a.b.apk")
        self.assertEqual(draft_release.github_asset_name("a+b.apk"), "a+b.apk")
        self.assertNotEqual(
            draft_release.github_asset_name("a b.apk"),
            draft_release.github_asset_name("a+b.apk"),
        )


class CollectAttributionTests(unittest.TestCase):
    def test_collect_attributes_sanitized_asset_via_build_status(self) -> None:
        contents = {
            "ci-transfer-apk-sources--discord--venus--apk-sources.json":
                APK_SOURCES_JSON,
            ASSET_APK: b"apk-bytes",
            "ci-transfer-build-status--discord--venus--discord-venus-build.txt":
                STATUS_TXT.encode(),
            "ci-transfer-build-status--discord--venus--discord-venus.json":
                json.dumps(REPORT_JSON).encode(),
        }

        def fake_download(_tag, _repo, name, destination):
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(contents[name])

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with mock.patch.object(
                draft_release, "list_asset_names", return_value=list(contents)
            ), mock.patch.object(
                draft_release, "release_info",
                return_value={"isDraft": True, "assets": []},
            ), mock.patch.object(
                draft_release, "download_asset", side_effect=fake_download
            ):
                draft_release.collect_assets("2026.12.09.1210", "OkiAir914/Morphe-AutoBuilds", root)
            self.assertTrue(
                (root / "all-apks" / "apk-discord-venus" / ASSET_APK).is_file()
            )
            self.assertFalse((root / "all-apks" / "unattributed").exists())


class PrepareReleaseAssetsTests(unittest.TestCase):
    def _build_results(self, root: Path) -> Path:
        reports = root / "build-results"
        reports.mkdir(parents=True)
        (reports / "discord-venus-build.txt").write_text(
            STATUS_TXT, encoding="utf-8"
        )
        (reports / "discord-venus.json").write_text(
            json.dumps(REPORT_JSON), encoding="utf-8"
        )
        return reports

    def test_recorded_output_apks_include_sanitized_form(self) -> None:
        # RC-D B4: this set IS the keep/filter decision, so assert it
        # exactly — assertIn let extra bogus entries pass undetected.
        with tempfile.TemporaryDirectory() as directory:
            reports = self._build_results(Path(directory))
            allowed = prepare_release_assets.recorded_output_apks(reports)
            self.assertEqual(allowed, {LOCAL_APK, ASSET_APK})

    def test_collect_apks_keeps_the_sanitized_asset(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            reports = self._build_results(root)
            folder = root / "all-apks" / "apk-discord-venus"
            folder.mkdir(parents=True)
            (folder / ASSET_APK).write_bytes(b"apk-bytes")
            allowed = prepare_release_assets.recorded_output_apks(reports)
            collected = prepare_release_assets.collect_apks(
                root / "all-apks", root / "release-apks", allowed
            )
            self.assertEqual([path.name for path in collected], [ASSET_APK])


class CheckReleaseAssetsTests(unittest.TestCase):
    def test_expected_output_apks_include_sanitized_form(self) -> None:
        # RC-D B4: exact set, as with recorded_output_apks above.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "discord-venus.json").write_text(
                json.dumps(REPORT_JSON), encoding="utf-8"
            )
            self.assertEqual(
                check_release_assets.expected_output_apks(root),
                {LOCAL_APK, ASSET_APK},
            )


class CheckReleaseAssetsMainTests(unittest.TestCase):
    """main()-level regression for the run-#12 CHECK leg.

    The re-audit board reproduced the failure the unit tests missed:
    ``expected_output_apks()`` returns BOTH the raw (spaced) and the
    sanitized name, and ``main()`` computed ``missing = expected -
    set(apks)`` against on-disk files that only ever carry the
    sanitized form — so the shipped Discord APK was reported missing,
    ``main()`` returned 1 and wrote ``skip_release=true``.  These tests
    drive ``main()`` itself with the production shapes.
    """

    MATRIX = [{"app_name": "discord", "source": "venus"}]

    def _run_main(
        self,
        root: Path,
        *,
        reports: dict[str, object] | None,
        apk_files: list[str],
        matrix: list[dict] | None,
    ) -> tuple[int, str, str]:
        report_root = root / "build-results"
        report_root.mkdir(parents=True)
        for filename, payload in (reports or {}).items():
            text = payload if isinstance(payload, str) else json.dumps(payload)
            (report_root / filename).write_text(text, encoding="utf-8")
        release_dir = root / "release-apks"
        release_dir.mkdir(parents=True)
        for name in apk_files:
            (release_dir / name).write_bytes(b"apk-bytes")
        output_file = root / "github-output.txt"
        output_file.write_text("", encoding="utf-8")
        env = {"GITHUB_OUTPUT": str(output_file)}
        if matrix is not None:
            env["EXPECTED_MATRIX"] = json.dumps(matrix)
        stdout = io.StringIO()
        real_expected = check_release_assets.expected_output_apks
        real_load = check_release_assets.load_build_reports
        with (
            # NOTE: expected_output_apks' report_root default was bound
            # at definition time, so patching REPORT_ROOT alone would
            # silently read the caller's ./build-results instead.
            mock.patch.object(
                check_release_assets,
                "expected_output_apks",
                lambda: real_expected(report_root),
            ),
            # Same binding for the pair-enumeration loader (C4-04):
            # main() must see THIS fixture's reports, not ./build-results.
            mock.patch.object(
                check_release_assets,
                "load_build_reports",
                lambda _root=None: real_load(report_root),
            ),
            mock.patch.object(check_release_assets, "RELEASE_DIR", release_dir),
            mock.patch.dict(os.environ, env, clear=True),
            mock.patch.object(check_release_assets, "subprocess"),
            redirect_stdout(stdout),
        ):
            rc = check_release_assets.main()
        return rc, output_file.read_text(encoding="utf-8"), stdout.getvalue()

    def test_main_accepts_sanitized_asset_for_spaced_recorded_name(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            rc, output, _stdout = self._run_main(
                Path(directory),
                reports={"discord-venus.json": REPORT_JSON},
                apk_files=[ASSET_APK],
                matrix=self.MATRIX,
            )
        self.assertEqual(rc, 0)
        self.assertIn("skip_release=false", output)
        self.assertNotIn("skip_release=true", output)

    def test_main_reports_genuinely_missing_apk_by_sanitized_name(self) -> None:
        report = dict(REPORT_JSON)
        report["output_apks"] = [LOCAL_APK, "other-arm64-v8a-venus-v1.0.apk"]
        with tempfile.TemporaryDirectory() as directory:
            rc, output, stdout = self._run_main(
                Path(directory),
                reports={"discord-venus.json": report},
                apk_files=[ASSET_APK],
                matrix=self.MATRIX,
            )
        self.assertEqual(rc, 1)
        self.assertIn("skip_release=true", output)
        self.assertIn("other-arm64-v8a-venus-v1.0.apk", stdout)
        # The present Discord APK must NOT be reported missing in
        # either its raw or its sanitized form.
        missing_line = next(
            line for line in stdout.splitlines() if "missing" in line
        )
        self.assertNotIn("discord-arm64-v8a-venus", missing_line)

    def test_main_fails_when_reports_lost_but_matrix_nonempty(self) -> None:
        # AO-X-10: build reports are gone but an APK survived in
        # release-apks; with a non-empty EXPECTED_MATRIX this layer
        # must fail closed instead of silently passing.
        with tempfile.TemporaryDirectory() as directory:
            rc, output, stdout = self._run_main(
                Path(directory),
                reports=None,
                apk_files=[ASSET_APK],
                matrix=self.MATRIX,
            )
        self.assertEqual(rc, 1)
        self.assertIn("skip_release=true", output)
        self.assertIn("::error::", stdout)

    def test_main_fails_on_corrupt_reports_with_nonempty_matrix(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            rc, output, _stdout = self._run_main(
                Path(directory),
                reports={"discord-venus.json": "{not json"},
                apk_files=[ASSET_APK],
                matrix=self.MATRIX,
            )
        self.assertEqual(rc, 1)
        self.assertIn("skip_release=true", output)

    def test_main_fails_on_unexpected_apk(self) -> None:
        # AO-X-10: an APK with no successful build report is an
        # error, not a warning.
        with tempfile.TemporaryDirectory() as directory:
            rc, output, stdout = self._run_main(
                Path(directory),
                reports={"discord-venus.json": REPORT_JSON},
                apk_files=[ASSET_APK, "stray-arm64-v8a-venus-v9.9.apk"],
                matrix=self.MATRIX,
            )
        self.assertEqual(rc, 1)
        self.assertIn("skip_release=true", output)
        self.assertIn("::error::", stdout)
        self.assertIn("stray-arm64-v8a-venus-v9.9.apk", stdout)


if __name__ == "__main__":
    unittest.main()
