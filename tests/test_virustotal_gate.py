import hashlib
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from scripts import create_release, generate_release_details, virustotal_gate
from scripts import report_build_failure, report_virustotal_exclusions


def _vt_payload() -> dict:
    return {
        "results": [
            {
                "file": "youtube-morphe-arm64-v8a.apk",
                "sha256": "a" * 64,
                "verdict": "malicious",
                "malicious": 3,
                "suspicious": 1,
                "harmless": 20,
                "undetected": 40,
                "permalink": "https://www.virustotal.com/gui/file/aaa",
                "engines": {},
                "method": "uploaded",
                "analysis_id": "analysis-fixture",
                "last_analysis_date": int(time.time()) - 60,
            },
            {
                "file": "gboard-jason-arm64-v8a.apk",
                "sha256": "b" * 64,
                "verdict": "clean",
                "malicious": 0,
                "suspicious": 0,
                "harmless": 25,
                "undetected": 45,
                "permalink": "https://www.virustotal.com/gui/file/bbb",
                "engines": {},
                "method": "uploaded",
                "analysis_id": "analysis-fixture",
                "last_analysis_date": int(time.time()) - 60,
            },
        ],
        "failures": [],
        # HQ2 #5: production merged reports carry complete
        # provenance; the gate withholds everything without it.
        "provenance": {
            # Match the ambient run: on a workflow rerun
            # GITHUB_RUN_ATTEMPT is 2+, and a fixture pinned to
            # attempt 1 trips the gate's fail-closed provenance
            # check, withholding every pair (2026-12-12).
            "run_id": os.environ.get("GITHUB_RUN_ID") or "1",
            "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT") or "1",
            "release_tag": "2026-test",
            # Rows date 60s ago; the scan started before them.
            "scan_started_at": int(time.time()) - 3600,
        },
    }


class ComputeExclusionsTests(unittest.TestCase):
    def test_clean_pair_is_not_excluded(self) -> None:
        exclusions = virustotal_gate.compute_exclusions(
            _vt_payload(), [("gboard", "jason")]
        )
        self.assertEqual(exclusions, [])

    def test_non_fresh_clean_row_withholds_as_unknown(self) -> None:
        # Fresh rule: hash-lookup/cache/id-less clean rows never
        # ship, however recent.
        for mutate in (
            lambda r: r.update(method="hash lookup"),
            lambda r: r.update(method="persistent hash cache"),
            lambda r: r.update(analysis_id=""),
            lambda r: r.pop("method"),
        ):
            payload = _vt_payload()
            row = next(r for r in payload["results"]
                       if r["file"].startswith("gboard-"))
            mutate(row)
            exclusions = virustotal_gate.compute_exclusions(
                payload, [("gboard", "jason")])
            self.assertEqual(len(exclusions), 1)
            self.assertEqual(exclusions[0].verdict, "unknown")

    def test_row_before_scan_start_or_without_it_withholds(self) -> None:
        # Judicial negative: clean row with method + analysis_id
        # dated BEFORE provenance.scan_started_at (previous run),
        # and the same row with no scan_started_at at all, both
        # withhold as unknown.
        payload = _vt_payload()
        payload["provenance"]["scan_started_at"] = (
            int(time.time()) + 3600)
        exclusions = virustotal_gate.compute_exclusions(
            payload, [("gboard", "jason")])
        self.assertEqual(len(exclusions), 1)
        self.assertEqual(exclusions[0].verdict, "unknown")
        payload = _vt_payload()
        del payload["provenance"]["scan_started_at"]
        exclusions = virustotal_gate.compute_exclusions(
            payload, [("gboard", "jason")])
        self.assertEqual(len(exclusions), 1)
        self.assertEqual(exclusions[0].verdict, "unknown")

    def test_malicious_pair_is_excluded_with_details(self) -> None:
        exclusions = virustotal_gate.compute_exclusions(
            _vt_payload(), [("youtube", "morphe"), ("gboard", "jason")]
        )
        self.assertEqual(len(exclusions), 1)
        exclusion = exclusions[0]
        self.assertEqual(exclusion.app_name, "youtube")
        self.assertEqual(exclusion.verdict, "malicious")
        self.assertEqual(exclusion.malicious, 3)
        self.assertEqual(exclusion.suspicious, 1)
        self.assertEqual(exclusion.base_files, ["youtube-morphe-arm64-v8a.apk"])
        self.assertEqual(exclusion.sha256, ["a" * 64])

    def test_suspicious_verdict_is_excluded(self) -> None:
        payload = _vt_payload()
        # The gate derives the verdict from the counts, so model a
        # suspicious-only result with coherent counts.
        payload["results"][0]["verdict"] = "suspicious"
        payload["results"][0]["malicious"] = 0
        payload["results"][0]["suspicious"] = 2
        exclusions = virustotal_gate.compute_exclusions(
            payload, [("youtube", "morphe")]
        )
        self.assertEqual([item.verdict for item in exclusions], ["suspicious"])

    def test_missing_result_is_excluded_as_unknown(self) -> None:
        exclusions = virustotal_gate.compute_exclusions(
            _vt_payload(), [("twitch", "morphe")]
        )
        self.assertEqual(len(exclusions), 1)
        self.assertEqual(exclusions[0].verdict, "unknown")

    def test_scan_failure_is_excluded_as_unknown(self) -> None:
        payload = _vt_payload()
        payload["results"] = [
            item for item in payload["results"] if item["file"].startswith("gboard-")
        ]
        payload["failures"] = ["youtube-morphe-arm64-v8a.apk: analysis timed out"]
        exclusions = virustotal_gate.compute_exclusions(
            payload, [("youtube", "morphe")]
        )
        self.assertEqual(len(exclusions), 1)
        self.assertEqual(exclusions[0].verdict, "unknown")
        self.assertEqual(
            exclusions[0].failures,
            ["youtube-morphe-arm64-v8a.apk: analysis timed out"],
        )

    def test_failure_for_another_pair_does_not_exclude(self) -> None:
        payload = _vt_payload()
        payload["failures"] = ["twitch-morphe-arm64-v8a.apk: upload failed"]
        exclusions = virustotal_gate.compute_exclusions(
            payload, [("gboard", "jason")]
        )
        self.assertEqual(exclusions, [])

    # -- C5-03: every expected base file needs its own verdict -------

    def test_unscanned_expected_file_excludes_despite_clean_sibling(self) -> None:
        payload = _vt_payload()
        expected = {
            ("gboard", "jason"): [
                "gboard-jason-arm64-v8a.apk",
                "gboard-jason-armeabi-v7a.apk",
            ]
        }
        exclusions = virustotal_gate.compute_exclusions(
            payload, [("gboard", "jason")], expected_files=expected
        )
        self.assertEqual(len(exclusions), 1)
        self.assertEqual(exclusions[0].verdict, "unknown")
        self.assertIn("gboard-jason-armeabi-v7a.apk", exclusions[0].reason)

    def test_all_expected_files_clean_is_not_excluded(self) -> None:
        payload = _vt_payload()
        payload["results"].append(
            {
                "file": "gboard-jason-armeabi-v7a.apk",
                "sha256": "c" * 64,
                "verdict": "clean",
                "malicious": 0,
                "suspicious": 0,
                "harmless": 25,
                "undetected": 45,
                "permalink": "https://www.virustotal.com/gui/file/ccc",
                "engines": {},
                "method": "uploaded",
                "analysis_id": "analysis-fixture",
                "last_analysis_date": int(time.time()) - 60,
            }
        )
        expected = {
            ("gboard", "jason"): [
                "gboard-jason-arm64-v8a.apk",
                "gboard-jason-armeabi-v7a.apk",
            ]
        }
        exclusions = virustotal_gate.compute_exclusions(
            payload, [("gboard", "jason")], expected_files=expected
        )
        self.assertEqual(exclusions, [])

    def test_expected_file_with_recorded_failure_is_excluded(self) -> None:
        payload = _vt_payload()
        payload["failures"] = ["gboard-jason-armeabi-v7a.apk: timed out"]
        expected = {
            ("gboard", "jason"): [
                "gboard-jason-arm64-v8a.apk",
                "gboard-jason-armeabi-v7a.apk",
            ]
        }
        exclusions = virustotal_gate.compute_exclusions(
            payload, [("gboard", "jason")], expected_files=expected
        )
        self.assertEqual(len(exclusions), 1)

    def test_pair_absent_from_expected_map_is_withheld(self) -> None:
        # HQ2 #6: partial manifest loss must not degrade the pair
        # to report-only matching (the old legacy behaviour).
        payload = _vt_payload()
        expected = {("twitch", "morphe"): ["twitch-morphe-arm64-v8a.apk"]}
        exclusions = virustotal_gate.compute_exclusions(
            payload, [("gboard", "jason")], expected_files=expected
        )
        self.assertEqual(len(exclusions), 1)
        self.assertEqual(exclusions[0].verdict, "unknown")


class ExpectedBaseFilesTests(unittest.TestCase):
    def test_manifests_are_enumerated_per_pair(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for index, (app, source, name) in enumerate(
                (
                    ("gboard", "jason", "gboard-jason-arm64-v8a.apk"),
                    ("gboard", "jason", "gboard-jason-armeabi-v7a.apk"),
                    ("youtube", "morphe", "youtube-morphe-arm64-v8a.apk"),
                )
            ):
                sub = root / f"{app}-{source}-{index}"
                sub.mkdir(parents=True)
                (sub / "manifest.json").write_text(
                    json.dumps(
                        {
                            "app_name": app,
                            "source": source,
                            "path": f"/downloads/{name}",
                            "sha256": "a" * 64,
                        }
                    ),
                    encoding="utf-8",
                )
            found = virustotal_gate.expected_base_files(root)
        self.assertEqual(
            sorted(found[("gboard", "jason")]),
            ["gboard-jason-arm64-v8a.apk", "gboard-jason-armeabi-v7a.apk"],
        )
        self.assertEqual(
            found[("youtube", "morphe")], ["youtube-morphe-arm64-v8a.apk"]
        )

    def test_missing_root_yields_empty_map(self) -> None:
        self.assertEqual(
            virustotal_gate.expected_base_files(Path("/nonexistent-xyz")),
            {},
        )


def _release_fixture(root: Path) -> dict[str, Path]:
    artifact_root = root / "all-apks"
    release_dir = root / "release-apks"
    report_root = root / "build-results"
    for app, source, apk_name in (
        ("youtube", "morphe", "YouTube.apk"),
        ("gboard", "jason", "Gboard.apk"),
    ):
        artifact = artifact_root / f"apk-{app}-{source}"
        artifact.mkdir(parents=True)
        (artifact / apk_name).write_bytes(b"apk")
        release_dir.mkdir(parents=True, exist_ok=True)
        (release_dir / apk_name).write_bytes(b"apk")
        report_root.mkdir(parents=True, exist_ok=True)
        (report_root / f"{app}-{source}.json").write_text(
            json.dumps(
                {"app_name": app, "source": source, "status": "success"}
            ),
            encoding="utf-8",
        )
    vt_report = root / "virustotal_base_results.json"
    vt_report.write_text(json.dumps(_vt_payload()), encoding="utf-8")
    # HQ2 #6: production base-input manifests (with sha256 matching
    # the payload rows) for both pairs.
    base_inputs = root / "base-apk-inputs"
    for app, source, sha in (
        ("youtube", "morphe", "a" * 64),
        ("gboard", "jason", "b" * 64),
    ):
        sub = base_inputs / f"{app}-{source}"
        sub.mkdir(parents=True)
        (sub / "manifest.json").write_text(
            json.dumps(
                {
                    "app_name": app,
                    "source": source,
                    "path": f"{app}-{source}-arm64-v8a.apk",
                    "sha256": sha,
                }
            ),
            encoding="utf-8",
        )
    return {
        "artifact_root": artifact_root,
        "release_dir": release_dir,
        "report_root": report_root,
        "vt_report": vt_report,
        "base_inputs": base_inputs,
        "exclusions": root / "virustotal_exclusions.json",
    }


class EnforceReleaseGateTests(unittest.TestCase):
    def test_flagged_apk_is_pruned_and_recorded(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            paths = _release_fixture(Path(directory))
            exclusions = virustotal_gate.enforce_release_gate(
                vt_report=paths["vt_report"],
                artifact_root=paths["artifact_root"],
                report_root=paths["report_root"],
                release_dir=paths["release_dir"],
                exclusions_path=paths["exclusions"],
                release_tag="2026-test",
            )
            self.assertEqual([item.app_name for item in exclusions], ["youtube"])
            self.assertFalse((paths["release_dir"] / "YouTube.apk").exists())
            self.assertTrue((paths["release_dir"] / "Gboard.apk").exists())
            recorded = virustotal_gate.load_exclusions(paths["exclusions"])
            self.assertEqual(len(recorded), 1)
            self.assertEqual(recorded[0]["apk_files"], ["YouTube.apk"])
            self.assertEqual(recorded[0]["verdict"], "malicious")

    def test_missing_report_excludes_everything(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            paths = _release_fixture(Path(directory))
            exclusions = virustotal_gate.enforce_release_gate(
                vt_report=Path(directory) / "does-not-exist.json",
                artifact_root=paths["artifact_root"],
                report_root=paths["report_root"],
                release_dir=paths["release_dir"],
                exclusions_path=paths["exclusions"],
            )
            self.assertEqual(len(exclusions), 2)
            self.assertEqual(
                sorted(path.name for path in paths["release_dir"].glob("*.apk")),
                [],
            )


class CreateReleaseGateTests(unittest.TestCase):
    def test_create_release_does_not_upload_flagged_apk(self) -> None:
        # Draft-release semantics: build jobs already uploaded every APK
        # to the draft.  Finalization must DELETE the flagged app's asset
        # from the draft (so publishing can never expose it) and must not
        # delete or re-upload the clean app's asset.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            paths = _release_fixture(root)
            # Named as in production: verify_ready_to_publish knows
            # the published VT cache asset by this exact name.
            cache = root / "virustotal-cache-v1.json"
            notes = root / "release_notes.md"
            notes.write_text("notes", encoding="utf-8")
            # The draft's asset set must reflect deletions/uploads:
            # finalization re-reads it before publishing.  The
            # consolidated base report is there too: the workflow
            # uploads it to the draft before create-release runs.
            remote = {
                "YouTube.apk", "Gboard.apk",
                "virustotal_base_results.json",
                "virustotal_base_results.md",
            }

            def fake_release_info(_tag, _repo, **_kwargs):
                return {
                    "isDraft": True,
                    "assets": [{"name": name} for name in sorted(remote)],
                }

            def fake_delete(_tag, _repo, name):
                remote.discard(name)
                return True

            def fake_delete_many(_tag, _repo, names):
                for name in names:
                    remote.discard(name)
                return list(names)

            delete_one = mock.Mock(side_effect=fake_delete)
            delete_many = mock.Mock(side_effect=fake_delete_many)

            def fake_upload(_tag, _repo, path):
                remote.add(Path(path).name)
                return Path(path).name
            upload = mock.Mock(side_effect=fake_upload)

            with (
                mock.patch.object(create_release, "RELEASE_DIR", paths["release_dir"]),
                mock.patch.object(create_release, "VT_REPORT", paths["vt_report"]),
                mock.patch.object(create_release, "VT_CACHE", cache),
                mock.patch.object(create_release, "ARTIFACT_ROOT", paths["artifact_root"]),
                mock.patch.object(create_release, "REPORT_ROOT", paths["report_root"]),
                mock.patch.object(create_release, "BASE_INPUTS_DIR", paths["base_inputs"]),
                mock.patch.object(create_release, "EXCLUSIONS_PATH", paths["exclusions"]),
                mock.patch.object(create_release, "RELEASE_NOTES", notes),
                mock.patch.multiple(
                    create_release,
                    SHA256SUMS=root / "SHA256SUMS.txt",
                    VT_INSPECTIONS=root / "virustotal_inspections.json",
                    VT_REPORT_MD=root / "virustotal_base_results.md",
                ),
                mock.patch.object(
                    create_release,
                    "export_cache",
                    side_effect=lambda _report, output: output.write_text("{}\n", encoding="utf-8") or 1,
                ),
                mock.patch.object(
                    create_release.draft_release,
                    "release_info",
                    side_effect=fake_release_info,
                ),
                mock.patch.object(
                    create_release.draft_release,
                    "list_asset_names",
                    side_effect=lambda _tag, _repo, **_k: sorted(remote),
                ),
                mock.patch.object(
                    create_release.draft_release,
                    "list_asset_records",
                    # Digests from the fixture files at call time:
                    # SHA256SUMS is only written during the run (C4-12).
                    # HQ-H-32: kept APKs' stored digests are read too.
                    side_effect=lambda _tag, _repo, **_k: [
                        (
                            path.name,
                            "sha256:"
                            + hashlib.sha256(path.read_bytes()).hexdigest(),
                        )
                        for path in (
                            cache, root / "SHA256SUMS.txt",
                            paths["exclusions"], paths["vt_report"],
                        )
                        if path.is_file()
                    ] + [
                        (
                            path.name,
                            "sha256:"
                            + hashlib.sha256(path.read_bytes()).hexdigest(),
                        )
                        for path in paths["release_dir"].glob("*.apk")
                        if path.name in remote
                    ] + [
                        # C-1: the records listing is the reconcile's
                        # whole view; withheld APKs still on the
                        # draft appear here (digest unknown to fake).
                        (name, "")
                        for name in sorted(remote)
                        if name.endswith(".apk")
                        and not (paths["release_dir"] / name).is_file()
                    ],
                ),
                mock.patch.multiple(
                    create_release.draft_release,
                    delete_asset=delete_one,
                    delete_assets=delete_many,
                ),
                mock.patch.multiple(
                    create_release.draft_release,
                    upload_asset=upload,
                    upload_assets=lambda t, r, items: [
                        upload(t, r, p) or (n or p.name) for p, n in items
                    ],
                ),
                mock.patch.object(
                    create_release.draft_release, "remove_transfer_assets", return_value=[]
                ),
                mock.patch.object(
                    create_release.draft_release, "remove_incomplete_assets",
                    return_value=[],
                ),
                mock.patch.object(create_release.draft_release, "publish_draft") as publish,
                mock.patch.object(create_release, "run"),
            ):
                create_release.create_release("2026-test", "owner/repo")

            deleted = {
                call.args[2] for call in delete_one.call_args_list
            } | {
                name
                for call in delete_many.call_args_list
                for name in call.args[2]
            }
            self.assertIn("YouTube.apk", deleted)
            self.assertNotIn("Gboard.apk", deleted)
            uploaded = {call.args[2].name for call in upload.call_args_list}
            self.assertNotIn("YouTube.apk", uploaded)
            publish.assert_called_once()


class ReleaseDetailsExclusionTests(unittest.TestCase):
    def test_excluded_app_is_listed_as_excluded_not_included(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            build = root / "build"
            build.mkdir()
            for app, source in (("youtube", "morphe"), ("gboard", "jason")):
                (build / f"{app}-{source}.json").write_text(
                    json.dumps(
                        {
                            "app_name": app,
                            "source": source,
                            "status": "success",
                            "version": "1.0",
                            "applied_patches": ["Patch"],
                            # Gboard legs must report their fixed
                            # side-by-side package (2026-12-26).
                            **(
                                {
                                    "output_package": (
                                        "dev.jason.com.google.android"
                                        ".inputmethod.latin"
                                    )
                                }
                                if app == "gboard"
                                else {}
                            ),
                        }
                    ),
                    encoding="utf-8",
                )
            exclusions_path = root / "virustotal_exclusions.json"
            virustotal_gate.write_exclusions(
                exclusions_path,
                [
                    virustotal_gate.Exclusion(
                        app_name="youtube",
                        source="morphe",
                        verdict="malicious",
                        reason="VirusTotal did not return a clean verdict.",
                        base_files=["youtube-morphe-arm64-v8a.apk"],
                        malicious=3,
                        suspicious=1,
                        sha256=["a" * 64],
                        permalinks=["https://www.virustotal.com/gui/file/aaa"],
                        apk_files=["YouTube.apk"],
                    )
                ],
                release_tag="2026-test",
            )
            args = SimpleNamespace(
                tag="2026-test",
                repository="owner/repo",
                run_url="",
                build_results=build,
                download_results=root / "download",
                base_inputs=root / "base",
                virustotal=root / "vt.json",
                virustotal_exclusions=exclusions_path,
                output_root=root / "release-details",
                release_notes=root / "notes.md",
            )
            # HQ-M-46: generate() now runs validate_release_details
            # against the cwd patch config; give the fixture its own
            # minimal config instead of the repository's real one.
            (root / "my-patch-config.json").write_text(
                json.dumps(
                    {
                        "patch_list": [
                            {
                                "app_name": "gboard",
                                "source": "jason",
                                "force_enable": [],
                                "required": [],
                            },
                            {"app_name": "gboard", "source": "adobo", "force_enable": []},
                            {
                                "app_name": "gboard",
                                "source": "morning-entree",
                                "force_enable": [],
                            },
                            # The Jason leg validator requires every
                            # supplemental source to be present in
                            # config (empty selection in this fixture).
                            *[
                                {
                                    "app_name": "gboard",
                                    "source": source,
                                    "force_enable": [],
                                }
                                for source in (
                                    "rambler-enhancements",
                                    "gboard-tweaks",
                                    "encarnian",
                                )
                            ],
                        ]
                    }
                ),
                encoding="utf-8",
            )
            (root / "last-tags.json").write_text("{}", encoding="utf-8")
            _cwd = Path.cwd()
            try:
                os.chdir(root)
                release_dir, notes_path = generate_release_details.generate(args)
            finally:
                os.chdir(_cwd)

            notes = notes_path.read_text(encoding="utf-8")
            self.assertIn("## Excluded by VirusTotal scan", notes)
            self.assertIn("YouTube", notes.split("## Excluded by VirusTotal scan")[1])
            included_section = notes.split("## Excluded by VirusTotal scan")[0]
            self.assertNotIn("YouTube", included_section)
            self.assertIn("Gboard", included_section)

            index = (release_dir / "README.md").read_text(encoding="utf-8")
            self.assertIn("VirusTotal により除外されたアプリ", index)
            archived = virustotal_gate.load_exclusions(
                release_dir / "virustotal-exclusions.json"
            )
            self.assertEqual([item["app_name"] for item in archived], ["youtube"])
            self.assertFalse((release_dir / "apps" / "youtube").exists())
            self.assertTrue((release_dir / "apps" / "gboard").exists())


class ReportVirustotalExclusionsTests(unittest.TestCase):
    def test_dry_run_renders_issue_in_partial_failure_style(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "virustotal_exclusions.json"
            virustotal_gate.write_exclusions(
                path,
                [
                    virustotal_gate.Exclusion(
                        app_name="youtube",
                        source="morphe",
                        verdict="malicious",
                        reason="VirusTotal did not return a clean verdict.",
                        base_files=["youtube-morphe-arm64-v8a.apk"],
                        malicious=3,
                        suspicious=1,
                        sha256=["a" * 64],
                        permalinks=["https://www.virustotal.com/gui/file/aaa"],
                        apk_files=["YouTube.apk"],
                    )
                ],
                release_tag="2026-test",
            )
            import io
            from contextlib import redirect_stdout

            buffer = io.StringIO()
            # Test isolation: report() sets the process-global
            # report_build_failure.DRY_RUN and never restores it, which
            # silently disabled _close_related for every later test in
            # the process (test_failure_reporting failed when this file
            # ran first).  Restore the flag on exit.
            with (
                mock.patch.object(report_build_failure, "DRY_RUN", False),
                redirect_stdout(buffer),
            ):
                count = report_virustotal_exclusions.report(path, dry_run=True)
            output = buffer.getvalue()

        self.assertEqual(count, 1)
        self.assertIn(
            "[VirusTotal Exclusion] youtube (morphe) - withheld from release",
            output,
        )
        self.assertIn("withheld from the release", output)
        self.assertIn("This issue was created automatically.", output)
        self.assertIn("`malicious`", output)


class CountCoercionTests(unittest.TestCase):
    """HQ2 #3: counts are evidence, never coerced.

    The old contract coerced numeric strings and truncated floats
    (malicious=0.9 -> 0 -> "clean").  Present counts must now be
    non-negative ints; anything else derives "unknown" and the
    pair is withheld.
    """

    def test_numeric_string_counts_are_not_coerced(self) -> None:
        self.assertEqual(virustotal_gate._count({"malicious": "3"}, "malicious"), 0)
        self.assertEqual(virustotal_gate._count({"malicious": "0"}, "malicious"), 0)

    def test_non_numeric_values_become_zero_for_display(self) -> None:
        self.assertEqual(virustotal_gate._count({"malicious": "many"}, "malicious"), 0)
        self.assertEqual(virustotal_gate._count({"malicious": None}, "malicious"), 0)
        self.assertEqual(virustotal_gate._count({"malicious": [3]}, "malicious"), 0)
        self.assertEqual(virustotal_gate._count({}, "malicious"), 0)

    def test_int_and_float_counts(self) -> None:
        self.assertEqual(virustotal_gate._count({"malicious": 7}, "malicious"), 7)
        self.assertEqual(virustotal_gate._count({"malicious": 2.9}, "malicious"), 0)
        self.assertEqual(virustotal_gate._count({"malicious": True}, "malicious"), 0)
        self.assertEqual(virustotal_gate._count({"malicious": -1}, "malicious"), 0)

    def test_string_counts_derive_unknown_not_clean(self) -> None:
        item = {
            "malicious": "2",
            "suspicious": "0",
            "harmless": "10",
            "undetected": "50",
            "engines": {},
        }
        self.assertEqual(virustotal_gate._effective_verdict(item), "unknown")
        self.assertEqual(virustotal_gate._descriptive_verdict(item), "unknown")


def _production_row(
    *,
    verdict: str,
    malicious: int,
    suspicious: int,
    harmless: int = 20,
    undetected: int = 40,
    engines: dict | None = None,
    sha256: str = "c" * 64,
) -> dict:
    """A merged-report row in the exact shape production emits.

    Full ScanResult field set (timeout/unsupported are the current
    production names); ``verdict`` is whatever string the row happens
    to store -- production derive_verdict only ever stores
    clean/unsafe/unknown, but the gate must recompute, never trust it.
    """
    return {
        "file": "gateapp-morphe-arm64-v8a.apk",
        "sha256": sha256,
        "size": 12345678,
        "analysis_id": "analysis-gateapp-1",
        "malicious": malicious,
        "suspicious": suspicious,
        "harmless": harmless,
        "undetected": undetected,
        "timeout": 0,
        "failure": 0,
        "unsupported": 0,
        "verdict": verdict,
        "method": "uploaded",
        "engines": engines if engines is not None else {},
        "permalink": f"https://www.virustotal.com/gui/file/{sha256}",
        "last_analysis_date": int(time.time()) - 60,
        "reanalyzed": False,
    }


def _engine(category: str, result: str = "trojan.test") -> dict:
    return {
        "category": category,
        "result": result,
        "method": "blacklist",
        "engine_version": "1.0",
        "engine_update": "20240101",
    }


class DecisiveConfigurationTests(unittest.TestCase):
    """D5: decisive verdict configurations through compute_exclusions.

    Production derive_verdict only returns clean/unsafe/unknown, and
    the gate recomputes from counts+engines via _effective_verdict.
    These tests pin the configurations where a stored-string-trusting
    or count-only gate would decide differently.
    """

    PAIR = [("gateapp", "morphe")]
    # Scan start before every row date below (oldest is 3 days):
    # the evidence window, not the scan-start proof, decides
    # those cases.
    SCAN_STARTED_AT = int(time.time()) - 4 * 86400

    def _exclusions(self, row: dict):
        return virustotal_gate.compute_exclusions(
            {"results": [row], "failures": [],
             "provenance": {"scan_started_at": self.SCAN_STARTED_AT}},
            self.PAIR,
        )

    def _verdict(self, row: dict) -> str:
        return virustotal_gate._effective_verdict(
            row, self.SCAN_STARTED_AT)

    def test_unsafe_older_than_1_day_is_unknown_not_malicious(self) -> None:
        # Evidence window: 2-day unsafe is stale evidence
        # (unknown), 12-hour unsafe is malicious-withheld,
        # 1-day clean passes, 3-day clean is unknown.
        now = int(time.time())
        old_unsafe = _production_row(
            verdict="unsafe", malicious=1, suspicious=0,
            engines={"Huorong": _engine("malicious")})
        old_unsafe["last_analysis_date"] = now - 2 * 86400
        self.assertEqual(
            self._verdict(old_unsafe), "unknown")
        self.assertEqual(len(self._exclusions(old_unsafe)), 1)
        recent_unsafe = _production_row(
            verdict="unsafe", malicious=1, suspicious=0,
            engines={"Huorong": _engine("malicious")})
        recent_unsafe["last_analysis_date"] = now - 12 * 3600
        self.assertEqual(
            self._verdict(recent_unsafe), "unsafe")
        self.assertEqual(
            self._exclusions(recent_unsafe)[0].verdict, "malicious")
        old_clean = _production_row(verdict="clean", malicious=0,
                                    suspicious=0, engines={})
        old_clean["last_analysis_date"] = now - 86400
        self.assertEqual(
            self._verdict(old_clean), "clean")
        self.assertEqual(self._exclusions(old_clean), [])
        stale_clean = _production_row(verdict="clean", malicious=0,
                                      suspicious=0, engines={})
        stale_clean["last_analysis_date"] = now - 3 * 86400
        self.assertEqual(
            self._verdict(stale_clean), "unknown")
        self.assertEqual(len(self._exclusions(stale_clean)), 1)

    def test_single_low_confidence_malicious_is_not_excluded(self) -> None:
        # (a) Exactly 1 malicious from a low-confidence engine only.
        # RC7-01: it still ships, but under the distinct tolerated
        # verdict — never plain "clean".
        for engine_name in ("MaxSecure", "Gridinsoft"):
            with self.subTest(engine=engine_name):
                row = _production_row(
                    verdict="clean-tolerated",
                    malicious=1,
                    suspicious=0,
                    engines={engine_name: _engine("malicious", "PUP/Android.Generic")},
                )
                self.assertEqual(
                    self._verdict(row), "clean-tolerated"
                )
                self.assertEqual(self._exclusions(row), [])

    def test_single_major_engine_malicious_is_excluded(self) -> None:
        # (b) Exactly 1 malicious from a MAJOR engine.
        for engine_name in ("Kaspersky", "Google"):
            with self.subTest(engine=engine_name):
                row = _production_row(
                    verdict="unsafe",
                    malicious=1,
                    suspicious=0,
                    engines={engine_name: _engine("malicious")},
                )
                self.assertEqual(
                    self._verdict(row), "unsafe"
                )
                exclusions = self._exclusions(row)
                self.assertEqual(len(exclusions), 1)
                self.assertEqual(exclusions[0].app_name, "gateapp")
                self.assertEqual(exclusions[0].verdict, "malicious")
                self.assertEqual(exclusions[0].malicious, 1)
                self.assertEqual(exclusions[0].suspicious, 0)

    def test_malicious_count_with_empty_engines_is_excluded(self) -> None:
        # (c) malicious=3, no engine detail at all.
        row = _production_row(
            verdict="unsafe", malicious=3, suspicious=0, engines={}
        )
        self.assertEqual(self._verdict(row), "unsafe")
        exclusions = self._exclusions(row)
        self.assertEqual(len(exclusions), 1)
        self.assertEqual(exclusions[0].verdict, "malicious")
        self.assertEqual(exclusions[0].malicious, 3)

    def test_stored_clean_string_never_trusted_when_counts_unsafe(self) -> None:
        # (d) Stored verdict says "clean"; counts derive "unsafe".
        row = _production_row(
            verdict="clean", malicious=3, suspicious=1, engines={}
        )
        self.assertEqual(self._verdict(row), "unsafe")
        exclusions = self._exclusions(row)
        self.assertEqual(len(exclusions), 1)
        self.assertEqual(exclusions[0].verdict, "malicious")
        self.assertEqual(exclusions[0].malicious, 3)
        self.assertEqual(exclusions[0].suspicious, 1)

    def test_stored_malicious_string_never_trusted_when_counts_clean(self) -> None:
        # (e) "malicious" is a string production never stores as a
        # verdict (derive_verdict returns unsafe, and the descriptive
        # mapping lives only in exclusions output).  Counts derive
        # "clean", so the pair must NOT be excluded.
        row = _production_row(
            verdict="malicious", malicious=0, suspicious=0, engines={}
        )
        self.assertEqual(self._verdict(row), "clean")
        self.assertEqual(self._exclusions(row), [])


if __name__ == "__main__":
    unittest.main()
