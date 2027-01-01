"""Wave-1 batch A regression tests: finalization / publish.

- W1-01 (C4-01): ``list_asset_names`` must not demand equality with
  the capped ``gh release view`` listing at >=100 assets.
- W1-02 (C4-11): the withheld-APK deletion set in create_release
  comes from the cross-checked listing, not the truncated view.
- W1-28 (C4-08/C3-15): a draft stamped with another run's id is
  never adopted.
- W1-29 (C4-07/C3-10): an already-published, complete release is
  resumed so persist can run; an incomplete one still fails loudly.
- W1-30 (C4-04): EXPECTED_MATRIX pairs are enumerated — a missing
  or corrupt build report fails validation.
- W1-31 (C4-12): the publish gate requires the integrity assets,
  with stored digests matching the local bytes.
- W1-32 (C4-10): the tag step refuses a matrix that cannot fit
  under GitHub's 1,000-asset-per-release limit.

All `gh` interaction is mocked (cf. C8-02: no real API calls, no
real retry sleeps).
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from scripts import (
    check_release_assets,
    create_release,
    draft_release,
    generate_release_tag,
)


def _view_info(names: list[str], *, draft: bool = True) -> dict:
    return {
        "isDraft": draft,
        "tagName": "t",
        "assets": [{"name": name} for name in names],
    }


class ListAssetNamesScaleTests(unittest.TestCase):
    """W1-01: the paginated listing is authoritative at >=100 assets."""

    def _list(self, view_names: list[str], paginated_names: list[str]):
        with (
            mock.patch.object(
                draft_release, "release_info",
                return_value=_view_info(view_names),
            ),
            mock.patch.object(
                draft_release, "_paginated_asset_table",
                return_value=[
                    {"id": i, "name": name, "digest": "",
                     "state": "uploaded", "size": 1}
                    for i, name in enumerate(paginated_names)
                ],
            ),
            mock.patch.object(draft_release.time, "sleep"),
        ):
            return draft_release.list_asset_names("t", "o/r")

    def test_full_scale_listing_is_returned(self) -> None:
        all_names = [f"asset-{index:03d}" for index in range(850)]
        view_names = all_names[:100]  # GraphQL first:100 truncation
        self.assertEqual(self._list(view_names, all_names), all_names)

    def test_phantom_view_name_at_scale_still_raises(self) -> None:
        all_names = [f"asset-{index:03d}" for index in range(850)]
        view_names = all_names[:99] + ["phantom.apk"]
        with self.assertRaisesRegex(
            draft_release.ReleaseInfoError, "phantom.apk"
        ):
            self._list(view_names, all_names)

    def test_mismatch_below_limit_still_raises(self) -> None:
        view_names = [f"asset-{index:03d}" for index in range(99)]
        paginated = view_names + ["extra.apk"]
        with self.assertRaisesRegex(
            draft_release.ReleaseInfoError, "inconsistent"
        ):
            self._list(view_names, paginated)


class CreateReleaseDeletionSetTests(unittest.TestCase):
    """W1-02: withheld APKs are deleted from the full listing."""

    def test_withheld_apk_beyond_the_view_cap_is_deleted(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            release_dir = root / "release-apks"
            release_dir.mkdir()
            (release_dir / "keep.apk").write_bytes(b"keep")
            collected = root / "all-apks" / "apk-app-x"
            collected.mkdir(parents=True)
            (collected / "keep.apk").write_bytes(b"keep")
            (collected / "Flagged.apk").write_bytes(b"flagged")
            report = root / "virustotal_base_results.json"
            report.write_text("{}", encoding="utf-8")
            notes = root / "release_notes.md"
            notes.write_text("notes", encoding="utf-8")
            full_listing = [
                "keep.apk", "Flagged.apk",
                "virustotal-cache-v1.json", "SHA256SUMS.txt",
                "virustotal_exclusions.json",
                "virustotal_base_results.json",
            ]
            # Stateful fake backend: a delete changes later listings,
            # exactly like the real release.
            remote_names = set(full_listing)
            deleted: list[str] = []

            def fake_delete(_tag, _repo, name):
                remote_names.discard(name)
                deleted.append(name)

            def records(_tag, _repo, **_kwargs):
                result = []
                for path in (
                    root / "virustotal-cache-v1.json",
                    root / "SHA256SUMS.txt",
                    root / "virustotal_exclusions.json",
                    report,
                ):
                    if path.is_file():
                        digest = hashlib.sha256(path.read_bytes()).hexdigest()
                        result.append((path.name, f"sha256:{digest}"))
                # HQ-H-32: stored digests for the APKs still on the
                # draft (Flagged.apk has been deleted by this point).
                seen = {name for name, _digest in result}
                for name in sorted(remote_names):
                    if name in seen:
                        continue
                    apk_path = release_dir / name
                    if name.endswith(".apk") and apk_path.is_file():
                        digest = hashlib.sha256(apk_path.read_bytes()).hexdigest()
                        result.append((name, f"sha256:{digest}"))
                    else:
                        # C-1: the single records listing is the
                        # reconcile's whole view, so withheld assets
                        # beyond the view cap appear here too.
                        result.append((name, ""))
                return result

            with (
                mock.patch.object(create_release, "RELEASE_DIR", release_dir),
                mock.patch.object(create_release, "ARTIFACT_ROOT", root / "all-apks"),
                mock.patch.object(create_release, "REPORT_ROOT", root / "build-results"),
                mock.patch.object(create_release, "VT_REPORT", report),
                mock.patch.object(
                    create_release, "VT_CACHE", root / "virustotal-cache-v1.json"
                ),
                mock.patch.object(create_release, "RELEASE_NOTES", notes),
                mock.patch.object(
                    create_release, "SHA256SUMS", root / "SHA256SUMS.txt"
                ),
                mock.patch.object(
                    create_release, "EXCLUSIONS_PATH",
                    root / "virustotal_exclusions.json",
                ),
                # The release VIEW is truncated: it never shows
                # Flagged.apk.  The cross-checked listing does.
                mock.patch.object(
                    create_release.draft_release, "release_info",
                    return_value=_view_info(["keep.apk"]),
                ),
                mock.patch.object(
                    create_release.draft_release, "list_asset_names",
                    side_effect=lambda _tag, _repo, **_k: sorted(remote_names),
                ),
                mock.patch.object(
                    create_release.draft_release, "list_asset_records",
                    side_effect=records,
                ),
                mock.patch.object(
                    create_release.virustotal_gate, "enforce_release_gate",
                    side_effect=lambda **kwargs: create_release.virustotal_gate
                    .write_exclusions(
                        kwargs["exclusions_path"], [], release_tag="t"
                    ),
                ),
                mock.patch.object(
                    create_release, "export_cache",
                    side_effect=lambda _report, output: output.write_text(
                        "{}\n", encoding="utf-8"
                    ) or 1,
                ),
                mock.patch.multiple(
                    create_release.draft_release,
                    upload_asset=mock.Mock(),
                    upload_assets=lambda t, r, items: [
                        n or p.name for p, n in items
                    ],
                ),
                mock.patch.object(
                    create_release.draft_release, "delete_asset",
                    side_effect=fake_delete,
                ),
                mock.patch.object(
                    create_release.draft_release, "delete_assets",
                    side_effect=lambda _t, _r, names: [
                        fake_delete(_t, _r, name) for name in names
                    ],
                ),
                mock.patch.object(
                    create_release.draft_release, "remove_transfer_assets",
                    return_value=[],
                ),
                mock.patch.object(
                    create_release.draft_release, "remove_incomplete_assets",
                    return_value=[],
                ),
                mock.patch.object(create_release.draft_release, "publish_draft") as publish,
            ):
                create_release.create_release("t", "o/r")
            self.assertEqual(set(deleted), {"Flagged.apk"})
            publish.assert_called_once()


class EnsureDraftOwnershipTests(unittest.TestCase):
    """W1-28: run-id binding on the shared transfer draft."""

    def setUp(self) -> None:
        draft_release._RELEASE_ID_CACHE.clear()

    def tearDown(self) -> None:
        draft_release._RELEASE_ID_CACHE.clear()

    def _run_fake(self, info: dict | None, body: str = ""):
        created: list[list[str]] = []

        def fake_run(command, check=True, **_kwargs):
            if command[:3] == ["gh", "release", "view"]:
                return mock.Mock(
                    returncode=0,
                    stdout=json.dumps(info) if info is not None else "",
                    stderr="",
                )
            if command[:2] == ["gh", "api"]:
                # Model the api surface faithfully: the id lookup
                # returns a numeric id, the releases-list lookup
                # returns the draft's record, anything else (the
                # body read) returns the stamped body.
                jq = command[command.index("--jq") + 1] if "--jq" in command else ""
                if jq == ".id":
                    return mock.Mock(returncode=0, stdout="424242\n", stderr="")
                if "tag_name" in jq:
                    return mock.Mock(
                        returncode=0,
                        stdout=json.dumps(
                            {"id": 424242, "tag_name": "t", "draft": True}
                        ) + "\n",
                        stderr="",
                    )
                return mock.Mock(returncode=0, stdout=body, stderr="")
            if command[:3] == ["gh", "release", "create"]:
                created.append(command)
                return mock.Mock(returncode=0, stdout="", stderr="")
            raise AssertionError(f"unexpected command: {command}")

        return fake_run, created

    def test_other_runs_draft_is_refused(self) -> None:
        info = _view_info([])
        fake_run, _ = self._run_fake(info, body="notes\nMorphe-Run-Id: 111\n")
        with (
            mock.patch.object(draft_release, "run", side_effect=fake_run),
            mock.patch.object(draft_release.time, "sleep"),
        ):
            with self.assertRaisesRegex(RuntimeError, "belongs to run 111"):
                draft_release.ensure_draft(
                    "t", "o/r", title="t", run_owner="222"
                )

    def test_own_draft_is_reused(self) -> None:
        info = _view_info([])
        fake_run, _ = self._run_fake(info, body="Morphe-Run-Id: 222")
        with mock.patch.object(draft_release, "run", side_effect=fake_run):
            result = draft_release.ensure_draft(
                "t", "o/r", title="t", run_owner="222"
            )
        self.assertEqual(result, info)

    def test_unstamped_draft_is_reused(self) -> None:
        # Audit B-06 supersedes the original W1-28 behaviour: once
        # every workflow draft is stamped, an UNSTAMPED draft must be
        # refused when a run owner is asserted (it was created outside
        # the run discipline).  The test name is kept for history.
        info = _view_info([])
        fake_run, _ = self._run_fake(info, body="Build in progress.")
        with mock.patch.object(draft_release, "run", side_effect=fake_run):
            with self.assertRaisesRegex(RuntimeError, "no Morphe-Run-Id"):
                draft_release.ensure_draft(
                    "t", "o/r", title="t", run_owner="222"
                )

    def test_created_draft_is_stamped(self) -> None:
        info = _view_info([])
        calls = {"view": 0}

        def fake_run(command, check=True, **_kwargs):
            if command[:3] == ["gh", "release", "view"]:
                calls["view"] += 1
                if calls["view"] == 1:
                    return mock.Mock(
                        returncode=1, stdout="", stderr="release not found"
                    )
                return mock.Mock(
                    returncode=0, stdout=json.dumps(info), stderr=""
                )
            if command[:2] == ["gh", "api"]:
                # Draft-resolution fallback (releases list): the tag
                # is genuinely absent, so the list is empty.
                return mock.Mock(returncode=0, stdout="", stderr="")
            if command[:3] == ["gh", "release", "create"]:
                fake_run.created = command  # type: ignore[attr-defined]
                return mock.Mock(returncode=0, stdout="", stderr="")
            raise AssertionError(f"unexpected command: {command}")

        with mock.patch.object(draft_release, "run", side_effect=fake_run):
            draft_release.ensure_draft("t", "o/r", title="t", run_owner="222")
        notes = fake_run.created[  # type: ignore[attr-defined]
            fake_run.created.index("--notes") + 1  # type: ignore[attr-defined]
        ]
        self.assertIn("Morphe-Run-Id: 222", notes)


class ResumePublishedReleaseTests(unittest.TestCase):
    """W1-29: published releases resume instead of hard-blocking.

    PDCA P-10: the fixture carries the real shapes (attributable
    final APK name, tag-matched exclusions, provenance-complete
    VT report with a clean entry) because resume re-derives the
    VT decision for the published set.
    """

    APK = "app-arm64-v8a-src-v1.apk"
    COMPLETE = [
        APK, "SHA256SUMS.txt",
        "virustotal-cache-v1.json", "virustotal_exclusions.json",
        # Audit B-05: the base VT report pair is part of the required
        # finalized set (the publish gate refuses without it too).
        "virustotal_base_results.json", "virustotal_base_results.md",
        # HQ-H-34: resume verifies to publish-gate strength, so a
        # complete release includes the final VT report pair.
        "virustotal_final_results.json", "virustotal_final_results.md",
    ]

    def _create(self, names: list[str]):
        delete = mock.Mock()
        publish = mock.Mock()
        # R9-X: the snapshot mock used to return the relative
        # Path("persist-inputs"), so the resume path created that
        # directory in the real working tree on every suite run
        # (A9-03: persist-inputs/ is forbidden in the candidate
        # tree).  Return a temp-dir path instead; the tests only
        # assert the snapshot was called, never its location.
        with tempfile.TemporaryDirectory() as directory:
            snapshot = mock.Mock(
                return_value=Path(directory) / "persist-inputs"
            )

            def fake_download(_tag, _repo, name, dest):
                # Audit B-05: resume cross-checks SHA256SUMS against the
                # stored asset digests; serve a consistent pair.
                # PDCA P-10: serve the real exclusions/report shapes
                # the VT re-verification consumes.
                if name == "virustotal_exclusions.json":
                    Path(dest).write_text(json.dumps({
                        "version": 1, "release_tag": "t",
                        "exclusions": [],
                    }), encoding="utf-8")
                elif name == "virustotal_base_results.json":
                    Path(dest).write_text(json.dumps({
                        "results": [{
                            "file": "app-src-arm64-v8a.apk",
                            "sha256": "b" * 64,
                            "size": 123,
                            "analysis_id": "analysis-app-src",
                            "verdict": "clean",
                            "malicious": 0, "suspicious": 0,
                            "harmless": 25, "undetected": 45,
                            "timeout": 0, "failure": 0, "unsupported": 0,
                            "method": "uploaded",
                            "engines": {},
                            "permalink": "https://example.invalid/vt",
                            "last_analysis_date": int(time.time()),
                            "reanalyzed": False,
                        }],
                        "failures": [],
                        "provenance": {
                            "run_id": "1", "run_attempt": "1",
                            "release_tag": "t",
                            "scan_started_at": int(time.time()) - 3600,
                        },
                    }), encoding="utf-8")
                elif "resume-integrity" in str(dest):
                    Path(dest).write_text("{}", encoding="utf-8")
                else:
                    Path(dest).write_text(
                        f"{'a' * 64}  {self.APK}\n", encoding="utf-8"
                    )

            with (
                mock.patch.object(
                    create_release.draft_release, "release_info",
                    return_value=_view_info(names, draft=False),
                ),
                mock.patch.object(
                    create_release.draft_release, "list_asset_names",
                    return_value=list(names),
                ),
                mock.patch.object(
                    create_release.draft_release, "download_asset",
                    side_effect=fake_download,
                ),
                mock.patch.object(
                    create_release.draft_release, "list_asset_records",
                    return_value={self.APK: "sha256:" + "a" * 64},
                ),
                mock.patch.multiple(
                    create_release.draft_release,
                    delete_asset=delete,
                    delete_assets=lambda t, r, names: [
                        delete(t, r, name) or name for name in names
                    ],
                    publish_draft=publish,
                ),
                mock.patch.object(create_release, "snapshot_persist_inputs", snapshot),
            ):
                create_release.create_release("t", "o/r")
        return delete, publish, snapshot

    def test_complete_published_release_resumes(self) -> None:
        delete, publish, snapshot = self._create(list(self.COMPLETE))
        delete.assert_not_called()
        publish.assert_not_called()
        snapshot.assert_called_once_with()

    def test_transfer_debris_is_removed_on_resume(self) -> None:
        names = self.COMPLETE + [
            "ci-transfer-build-status--app--x--app-x-build.txt"
        ]
        delete, publish, snapshot = self._create(names)
        self.assertEqual(
            {call.args[2] for call in delete.call_args_list},
            {"ci-transfer-build-status--app--x--app-x-build.txt"},
        )
        snapshot.assert_called_once_with()

    def test_incomplete_published_release_still_fails(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "published but incomplete"):
            self._create(["app.apk", "SHA256SUMS.txt"])

    def test_collect_is_a_noop_for_published_release(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            download = mock.Mock()
            with (
                mock.patch.object(
                    draft_release, "list_asset_names",
                    return_value=list(self.COMPLETE),
                ),
                mock.patch.object(
                    draft_release, "release_info",
                    return_value=_view_info(self.COMPLETE, draft=False),
                ),
                mock.patch.object(draft_release, "download_asset", download),
            ):
                collected = draft_release.collect_assets(
                    "t", "o/r", Path(directory)
                )
            self.assertTrue(all(not paths for paths in collected.values()))
            download.assert_not_called()


class CheckReleaseAssetsPairTests(unittest.TestCase):
    """W1-30: matrix pairs are enumerated; lost reports fail."""

    def _main(self, root: Path, reports: dict[str, object], matrix: list):
        report_root = root / "build-results"
        report_root.mkdir(parents=True)
        for filename, payload in reports.items():
            text = payload if isinstance(payload, str) else json.dumps(payload)
            (report_root / filename).write_text(text, encoding="utf-8")
        release_dir = root / "release-apks"
        release_dir.mkdir(parents=True)
        (release_dir / "A.apk").write_bytes(b"apk")
        output = root / "github-output.txt"
        output.write_text("", encoding="utf-8")
        env = {
            "GITHUB_OUTPUT": str(output),
            "EXPECTED_MATRIX": json.dumps(matrix),
        }
        with (
            mock.patch.object(check_release_assets, "REPORT_ROOT", report_root),
            mock.patch.object(check_release_assets, "RELEASE_DIR", release_dir),
            # main() calls expected_output_apks() with its bound
            # default root, so substitute the fixture-root version.
            mock.patch.object(
                check_release_assets, "expected_output_apks",
                lambda: _raw_expected(report_root),
            ),
            mock.patch.dict(os.environ, env, clear=True),
            mock.patch.object(check_release_assets, "subprocess"),
        ):
            return check_release_assets.main(), output

    def test_missing_pair_report_excluded(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            code, output = self._main(
                root,
                {"a-x.json": {"app_name": "a", "source": "x",
                              "status": "success", "output_apks": ["A.apk"]}},
                [{"app_name": "a", "source": "x"},
                 {"app_name": "b", "source": "y"}],
            )
            self.assertEqual(code, 0)
            self.assertIn("skip_release=false", output.read_text(encoding="utf-8"))
            self.assertIn("b (y)", output.read_text(encoding="utf-8"))

    def test_corrupt_report_excluded(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            code, output = self._main(
                root,
                {"a-x.json": "{not json"},
                [{"app_name": "a", "source": "x"}],
            )
            self.assertEqual(code, 0)
            self.assertIn("skip_release=true", output.read_text(encoding="utf-8"))

    def test_unattributed_report_excluded(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            code, output = self._main(
                root,
                {"a-x.json": {"status": "success", "output_apks": ["A.apk"]}},
                [{"app_name": "a", "source": "x"}],
            )
            self.assertEqual(code, 0)
            self.assertIn("skip_release=true", output.read_text(encoding="utf-8"))

    def test_complete_pair_set_passes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            code, output = self._main(
                root,
                {"a-x.json": {"app_name": "a", "source": "x",
                              "status": "success", "output_apks": ["A.apk"]}},
                [{"app_name": "a", "source": "x"}],
            )
            self.assertEqual(code, 0)
            self.assertIn("skip_release=false", output.read_text(encoding="utf-8"))


def _raw_expected(report_root: Path) -> set[str]:
    """expected_output_apks semantics against an explicit root."""
    names: set[str] = set()
    for path in sorted(report_root.glob("*.json")):
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if (
            isinstance(payload, dict)
            and payload.get("status") == "success"
            and payload.get("app_name")
            and payload.get("source")
        ):
            for item in payload.get("output_apks") or []:
                if isinstance(item, str) and item:
                    names.add(Path(item).name)
                    names.add(check_release_assets.github_asset_name(Path(item).name))
    return names


class VerifyRemoteIntegrityTests(unittest.TestCase):
    """W1-31: integrity assets must be present and digest-matching."""

    def _verify(self, root: Path, records: list, names: list[str]):
        local = root / "SHA256SUMS.txt"
        local.write_text("sums", encoding="utf-8")
        with (
            mock.patch.object(
                create_release.draft_release, "release_info",
                return_value=_view_info(names),
            ),
            mock.patch.object(
                create_release.draft_release, "list_asset_names",
                return_value=list(names),
            ),
            mock.patch.object(
                create_release.draft_release, "list_asset_records",
                return_value=records,
            ),
        ):
            create_release.verify_ready_to_publish(
                "t", "o/r", {"app.apk"},
                integrity_files={"SHA256SUMS.txt": local},
            )
        return local

    def test_matching_digest_passes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            local = root / "SHA256SUMS.txt"
            local.write_text("sums", encoding="utf-8")
            digest = "sha256:" + hashlib.sha256(b"sums").hexdigest()
            self._verify(
                root,
                [("app.apk", None), ("SHA256SUMS.txt", digest)],
                ["app.apk", "SHA256SUMS.txt"],
            )

    def test_mismatched_digest_fails(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaisesRegex(RuntimeError, "Refusing to publish"):
                self._verify(
                    root,
                    [("app.apk", None), ("SHA256SUMS.txt", "sha256:" + "0" * 64)],
                    ["app.apk", "SHA256SUMS.txt"],
                )

    def test_missing_digest_fails(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaisesRegex(RuntimeError, "Refusing to publish"):
                self._verify(
                    root,
                    [("app.apk", None), ("SHA256SUMS.txt", None)],
                    ["app.apk", "SHA256SUMS.txt"],
                )

    def test_missing_integrity_asset_fails(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaisesRegex(RuntimeError, "missing from the draft"):
                self._verify(root, [("app.apk", None)], ["app.apk"])


class GenerateTagAssetGuardTests(unittest.TestCase):
    """W1-32: oversized matrices are refused at the tag step."""

    def _main(self, root: Path, count: int) -> tuple[int, Path]:
        output = root / "github-output.txt"
        env = {
            "GITHUB_OUTPUT": str(output),
            "EXPECTED_MATRIX": json.dumps(
                [{"app_name": f"app{index}", "source": "x"}
                 for index in range(count)]
            ),
        }
        with mock.patch.dict(os.environ, env, clear=True):
            return generate_release_tag.main(), output

    def test_oversized_matrix_is_refused(self) -> None:
        # PDCA P-68 boundary: 4 assets per target + 7 run-level
        # trips the 1,000-asset guard at 249 targets
        # (249 x 4 + 7 = 1,003), before any build minute.  The
        # coefficients themselves are pinned once, in
        # test_r2a_remediation.AssetProjectionRealityTests.
        with tempfile.TemporaryDirectory() as directory:
            code, output = self._main(Path(directory), 249)
            self.assertEqual(code, 1)
            self.assertFalse(output.exists())

    def test_largest_fitting_matrix_passes(self) -> None:
        # PDCA P-68 boundary, other side: 248 targets project to
        # 248 x 4 + 7 = 999 assets, one under the limit.
        with tempfile.TemporaryDirectory() as directory:
            code, output = self._main(Path(directory), 248)
            self.assertEqual(code, 0)
            self.assertIn("release_tag=", output.read_text(encoding="utf-8"))

    def test_current_scale_matrix_passes_after_aggregation(self) -> None:
        # HQ-C-10: at 12 assets per target a 90-target matrix needed
        # ~1,087 assets and was refused here.  Aggregation makes
        # the full current-scale run fit well under the limit.
        with tempfile.TemporaryDirectory() as directory:
            code, output = self._main(Path(directory), 90)
            self.assertEqual(code, 0)
            self.assertIn("release_tag=", output.read_text(encoding="utf-8"))

    def test_fitting_matrix_passes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            code, output = self._main(Path(directory), 165)
            self.assertEqual(code, 0)
            self.assertIn("release_tag=", output.read_text(encoding="utf-8"))

    def test_projection_math(self) -> None:
        # Derived from the production constants (PDCA P-68: one
        # canonical exact pin lives in test_r2a_remediation).
        per_target = generate_release_tag.ASSETS_PER_TARGET_ESTIMATE
        run_level = generate_release_tag.RUN_LEVEL_ASSET_ESTIMATE
        self.assertEqual(
            generate_release_tag.projected_asset_count([]), run_level
        )
        self.assertEqual(
            generate_release_tag.projected_asset_count([{}] * 90),
            90 * per_target + run_level,
        )
        # The guard boundary implied by the constants.
        largest = (
            generate_release_tag.GITHUB_ASSET_LIMIT - 1 - run_level
        ) // per_target
        self.assertLess(
            generate_release_tag.projected_asset_count([{}] * largest),
            generate_release_tag.GITHUB_ASSET_LIMIT,
        )
        self.assertGreaterEqual(
            generate_release_tag.projected_asset_count(
                [{}] * (largest + 1)
            ),
            generate_release_tag.GITHUB_ASSET_LIMIT,
        )


if __name__ == "__main__":
    unittest.main()
