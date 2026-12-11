"""Emergency HQ 2026-12-11 P0 batch 1: publish fail-closed (#1/#2/#10).

Fault injection for the three verified claims:

* #1 ``verify_ready_to_publish`` was never called on the workflow
  path and ``integrity_files`` was built then discarded; integrity
  uploads were best-effort with only a warning.
* #2 ``_reconcile_draft`` failed open on listing failure, digest
  listing failure, and deletion failure of non-APK assets, and a
  sync-failed APK's existing draft asset was left to ship.
* #10 ``publish_draft`` returned on exit code 0 and
  ``published=true`` was written with no post-publish re-read.

Each test injects the failure and asserts publishing blocks (or,
for the wiring test, that the verification is actually called
with the required integrity set).
"""

from __future__ import annotations

import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import create_release, draft_release


def _digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


class ReconcileFailClosedTests(unittest.TestCase):
    def _apk(self, root: Path, name: str = "Good.apk") -> Path:
        apk = root / name
        apk.write_bytes(b"good")
        return apk

    def test_listing_failure_blocks_reconcile(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            apk = self._apk(Path(d))
            with mock.patch.object(
                create_release.draft_release,
                "list_asset_records",
                side_effect=RuntimeError("rate limited"),
            ):
                with self.assertRaisesRegex(RuntimeError, "cannot be proven"):
                    create_release._reconcile_draft("tag", "o/r", [apk])

    def test_delete_failure_of_transfer_asset_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            apk = self._apk(Path(d))
            with mock.patch.object(
                create_release.draft_release,
                "list_asset_records",
                return_value=[
                    ("Good.apk", _digest(b"good")),
                    ("ci-transfer-bundle--x.tar", ""),
                ],
            ), mock.patch.object(
                create_release.draft_release,
                "delete_assets",
                side_effect=RuntimeError("delete failed"),
            ):
                with self.assertRaisesRegex(
                    RuntimeError, "ci-transfer-bundle--x.tar"
                ):
                    create_release._reconcile_draft("tag", "o/r", [apk])

    def test_digest_listing_failure_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            apk = self._apk(Path(d))
            # C-1: one listing carries names+digests; its failure
            # is the digest-listing failure and blocks reconcile.
            with mock.patch.object(
                create_release.draft_release,
                "list_asset_records",
                side_effect=RuntimeError("digest endpoint down"),
            ):
                with self.assertRaisesRegex(RuntimeError, "cannot be proven"):
                    create_release._reconcile_draft("tag", "o/r", [apk])

    def test_sync_failed_apk_delete_failure_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            good = self._apk(root)
            bad = root / "Bad.apk"
            bad.write_bytes(b"bad")

            def fake_sync(_tag, _repo, apks, *, records=None,
                          failures=None):
                kept = []
                for path in apks:
                    if path.name == "Bad.apk":
                        failures.append(
                            (path, RuntimeError("upload stalled"))
                        )
                    else:
                        kept.append(path.name)
                return (kept, [])

            with mock.patch.object(
                create_release.draft_release,
                "list_asset_records",
                return_value=[
                    ("Good.apk", _digest(b"good")),
                    ("Bad.apk", _digest(b"bad")),
                ],
            ), mock.patch.object(
                create_release, "sync_kept_apks", side_effect=fake_sync
            ), mock.patch.object(
                create_release.draft_release,
                "delete_assets",
                side_effect=RuntimeError("delete failed"),
            ):
                with self.assertRaisesRegex(RuntimeError, "Bad.apk"):
                    create_release._reconcile_draft(
                        "tag", "o/r", [good, bad]
                    )


class CreateReleaseWiringTests(unittest.TestCase):
    """Full create_release path with a fake draft backend."""

    def _run(self, root: Path, *, asset_names, upload_side_effect=None,
             verify_side_effect=None):
        release_dir = root / "release-apks"
        release_dir.mkdir(parents=True)
        (release_dir / "App.apk").write_bytes(b"apk")
        vt_report = root / "virustotal_base_results.json"
        vt_report.write_text("{}", encoding="utf-8")
        notes = root / "release_notes.md"
        notes.write_text("notes", encoding="utf-8")
        integrity_paths = [
            release_dir / "App.apk",
            root / "SHA256SUMS.txt",
            root / "virustotal_exclusions.json",
            vt_report,
        ]

        present = set(asset_names)

        def records(_tag, _repo, **_kwargs):
            # Model the draft: only assets initially present or
            # successfully uploaded have stored digests (C-1: the
            # records listing is verify's whole view).
            return [
                (path.name, _digest(path.read_bytes()))
                for path in integrity_paths
                if path.is_file() and path.name in present
            ]

        def tracking_upload(tag, repo, path):
            if upload_side_effect is not None:
                upload_side_effect(tag, repo, path)
            present.add(Path(path).name)

        verify = mock.Mock(
            side_effect=verify_side_effect,
            return_value=set(asset_names),
        )
        publish = mock.Mock()
        self._last_verify = verify
        self._last_publish = publish
        output = root / "github_output.txt"
        output.write_text("", encoding="utf-8")
        with (
            mock.patch.dict(os.environ, {"GITHUB_OUTPUT": str(output)}),
            mock.patch.object(create_release, "RELEASE_DIR", release_dir),
            mock.patch.object(create_release, "VT_REPORT", vt_report),
            mock.patch.object(
                create_release, "VT_CACHE",
                root / "virustotal-cache-v1.json",
            ),
            mock.patch.object(create_release, "RELEASE_NOTES", notes),
            mock.patch.object(
                create_release, "SHA256SUMS", root / "SHA256SUMS.txt"
            ),
            mock.patch.object(
                create_release, "EXCLUSIONS_PATH",
                root / "virustotal_exclusions.json",
            ),
            mock.patch.object(
                create_release, "ARTIFACT_ROOT", root / "all-apks"
            ),
            mock.patch.object(
                create_release, "REPORT_ROOT", root / "build-results"
            ),
            mock.patch.multiple(
                create_release,
                VT_INSPECTIONS=root / "virustotal_inspections.json",
                VT_REPORT_MD=root / "virustotal_base_results.md",
            ),
            mock.patch.object(
                create_release.virustotal_gate,
                "enforce_release_gate",
                return_value=[],
            ),
            # No cache generated: it must stay out of the required
            # integrity set (#1).
            mock.patch.object(
                create_release, "export_cache", return_value=0
            ),
            mock.patch.object(
                create_release.draft_release,
                "release_info",
                return_value={"isDraft": True, "assets": []},
            ),
            mock.patch.object(
                create_release.draft_release,
                "list_asset_names",
                return_value=list(asset_names),
            ),
            mock.patch.object(
                create_release.draft_release,
                "list_asset_records",
                side_effect=records,
            ),
            mock.patch.multiple(
                create_release.draft_release,
                upload_asset=tracking_upload,
                upload_assets=lambda t, r, items: [
                    tracking_upload(t, r, p) or (n or p.name)
                    for p, n in items
                ],
            ),
            mock.patch.object(
                create_release.draft_release,
                "remove_transfer_assets",
                return_value=[],
            ),
            mock.patch.object(
                create_release.draft_release,
                "remove_incomplete_assets",
                return_value=[],
            ),
            mock.patch.object(
                create_release, "verify_ready_to_publish", verify
            ),
            mock.patch.object(
                create_release.draft_release, "publish_draft", publish
            ),
        ):
            create_release.create_release("tag", "owner/repo")
        return verify, publish, output.read_text(encoding="utf-8")

    _ASSETS = [
        "App.apk",
        "SHA256SUMS.txt",
        "virustotal_exclusions.json",
        "virustotal_base_results.json",
    ]

    def test_verify_is_called_with_required_integrity_set(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            verify, publish, output = self._run(
                Path(d), asset_names=self._ASSETS
            )
        # The wiring itself is asserted (#1 was invisible because
        # tests mocked the verifier without asserting the call).
        verify.assert_called_once()
        _tag, _repo, keep_names, integrity_files = verify.call_args.args
        self.assertEqual(keep_names, {"App.apk"})
        self.assertEqual(
            set(integrity_files),
            {
                "SHA256SUMS.txt",
                "virustotal_exclusions.json",
                "virustotal_base_results.json",
            },
        )
        # VT cache was not generated, so it is not required.
        self.assertNotIn("virustotal-cache-v1.json", integrity_files)
        publish.assert_called_once()
        self.assertEqual(
            publish.call_args.kwargs["expected_asset_names"],
            set(self._ASSETS),
        )
        self.assertEqual(
            set(publish.call_args.kwargs["expected_digests"]),
            set(self._ASSETS),
        )
        self.assertIn("published=true", output)

    def test_verify_failure_blocks_publish(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            with self.assertRaisesRegex(RuntimeError, "missing"):
                self._run(
                    root,
                    asset_names=self._ASSETS,
                    verify_side_effect=RuntimeError(
                        "Integrity asset(s) are missing"
                    ),
                )
        self._last_publish.assert_not_called()

    def test_integrity_upload_failure_blocks_publish(self) -> None:
        # Real verifier (not mocked): SHA256SUMS upload fails and
        # the asset never lands on the draft, so publishing must
        # block instead of shipping without it.
        def flaky_upload(_tag, _repo, path):
            if Path(path).name == "SHA256SUMS.txt":
                raise RuntimeError("upload failed")

        assets = [name for name in self._ASSETS if name != "SHA256SUMS.txt"]
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            # Bypass the mocked verifier by restoring the real one
            # through the side effect: call the original function.
            real_verify = create_release.verify_ready_to_publish

            def call_real(tag, repo, keep, integrity, **kwargs):
                return real_verify(tag, repo, keep, integrity, **kwargs)

            with self.assertRaisesRegex(RuntimeError, "SHA256SUMS"):
                self._run(
                    root,
                    asset_names=assets,
                    upload_side_effect=flaky_upload,
                    verify_side_effect=call_real,
                )
        self._last_publish.assert_not_called()


class PublishPostReadTests(unittest.TestCase):
    def _publish(self, infos, **kwargs):
        info_iter = iter(infos)
        with mock.patch.object(
            draft_release, "release_info",
            side_effect=lambda *_a, **_k: next(info_iter),
        ), mock.patch.object(draft_release, "run"), mock.patch.object(
            draft_release.time, "sleep"
        ):
            draft_release.publish_draft(
                "tag", "o/r", title="t", notes_file=Path("n.md"),
                acknowledged=True, expected_target="", **kwargs,
            )

    def test_still_draft_after_edit_raises(self) -> None:
        infos = [{"isDraft": True, "assets": []}] * 10
        with self.assertRaisesRegex(RuntimeError, "Failed to publish"):
            self._publish(infos)

    def test_asset_set_mismatch_raises(self) -> None:
        infos = [
            {"isDraft": True, "assets": []},
            {"isDraft": False, "assets": []},
            {"isDraft": False, "assets": []},
        ]
        with mock.patch.object(
            draft_release, "list_asset_names",
            return_value=["App.apk", "Stray.apk"],
        ):
            with self.assertRaisesRegex(RuntimeError, "Stray.apk"):
                self._publish(
                    infos, expected_asset_names={"App.apk"}
                )

    def test_digest_mismatch_raises(self) -> None:
        infos = [
            {"isDraft": True, "assets": []},
            {"isDraft": False, "assets": []},
            {"isDraft": False, "assets": []},
        ]
        with mock.patch.object(
            draft_release, "list_asset_names", return_value=["App.apk"]
        ), mock.patch.object(
            draft_release, "list_asset_records",
            return_value=[("App.apk", _digest(b"other"))],
        ):
            with self.assertRaisesRegex(RuntimeError, "digest"):
                self._publish(
                    infos,
                    expected_asset_names={"App.apk"},
                    expected_digests={"App.apk": _digest(b"apk")},
                )

    def test_exact_published_set_and_digests_pass(self) -> None:
        infos = [
            {"isDraft": True, "assets": []},
            {"isDraft": False, "assets": []},
            {"isDraft": False, "assets": []},
        ]
        with mock.patch.object(
            draft_release, "list_asset_names", return_value=["App.apk"]
        ), mock.patch.object(
            draft_release, "list_asset_records",
            return_value=[("App.apk", _digest(b"apk"))],
        ):
            self._publish(
                infos,
                expected_asset_names={"App.apk"},
                expected_digests={"App.apk": _digest(b"apk")},
            )


if __name__ == "__main__":
    unittest.main()
