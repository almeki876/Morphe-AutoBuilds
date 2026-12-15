"""R5-X remediation tests.

Covers RC5-01 (leading-dash filename injection into
``draft_release.py upload``), the Auditor B observation on
``providers.APP_METADATA_DIR`` CWD dependence, and the E3-02
observation that the provider-health merge must be intrinsically
idempotent.  Written as unittest TestCases so both pytest and the
CI unittest-discover gate collect them (C8-03).
"""

from __future__ import annotations

import contextlib
import copy
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scripts import draft_release, persist_provider_health  # noqa: E402
from src import provider_breaker, providers  # noqa: E402


def _upload_env():
    return mock.patch.dict(
        os.environ,
        {"RELEASE_TAG": "2026.12.10.0000", "GITHUB_REPOSITORY": "o/r"},
    )


class UploadDashNameGuardTests(unittest.TestCase):
    """RC5-01: glob-expanded dash filenames must not become options."""

    def _run_upload(self, argv: list[str]):
        stderr = io.StringIO()
        with _upload_env(), mock.patch.object(
            draft_release, "upload_asset"
        ) as upload, contextlib.redirect_stderr(stderr):
            with self.assertRaises(SystemExit) as raised:
                draft_release.main(argv)
        return raised.exception, upload, stderr.getvalue()

    def test_audit_fixture_dash_files_fail_before_any_upload(self) -> None:
        # The audit's exact probe: a workspace holding
        # ``--kind=build-status.apk`` and ``--app=victim.apk`` next
        # to the real APK, fed to the fixed ``upload -- *.apk``
        # call.  Previously the dash files were consumed as options
        # and real-app.apk was uploaded under a corrupted transfer
        # name; now the leg fails explicitly and uploads nothing.
        raised, upload, stderr = self._run_upload(
            [
                "upload", "--",
                "--kind=build-status.apk", "--app=victim.apk",
                "real-app.apk",
            ]
        )
        self.assertEqual(raised.code, 2)
        self.assertIn("--kind=build-status.apk", stderr)
        upload.assert_not_called()

    def test_short_dash_apk_fails_before_any_upload(self) -> None:
        raised, upload, stderr = self._run_upload(["upload", "--", "-x.apk"])
        self.assertEqual(raised.code, 2)
        self.assertIn("-x.apk", stderr)
        upload.assert_not_called()

    def test_plain_apk_uploads_under_its_plain_name(self) -> None:
        with _upload_env(), mock.patch.object(
            draft_release, "upload_asset"
        ) as upload, contextlib.redirect_stdout(io.StringIO()):
            result = draft_release.main(["upload", "--", "real-app.apk"])
        self.assertEqual(result, 0)
        upload.assert_called_once()
        self.assertEqual(upload.call_args.kwargs["asset_name"], "real-app.apk")
        self.assertEqual(upload.call_args.args[2], Path("real-app.apk"))

    def test_options_before_separator_still_apply(self) -> None:
        with _upload_env(), mock.patch.object(
            draft_release, "upload_asset"
        ) as upload, contextlib.redirect_stdout(io.StringIO()):
            result = draft_release.main(
                [
                    "upload",
                    "--kind", "build-status",
                    "--app", "victim",
                    "--source", "morphe",
                    "--",
                    "real-app.apk",
                ]
            )
        self.assertEqual(result, 0)
        upload.assert_called_once()
        self.assertEqual(
            upload.call_args.kwargs["asset_name"],
            draft_release.transfer_asset_name(
                "build-status", "victim", "morphe", "real-app.apk"
            ),
        )


class AppMetadataDirResolutionTests(unittest.TestCase):
    """B observation: APP_METADATA_DIR must not depend on the CWD."""

    def test_metadata_dir_is_repo_rooted_and_absolute(self) -> None:
        repo_root = Path(providers.__file__).resolve().parent.parent
        self.assertTrue(providers.APP_METADATA_DIR.is_absolute())
        self.assertEqual(
            providers.APP_METADATA_DIR, repo_root / "app-metadata"
        )

    def test_metadata_reads_from_a_different_cwd(self) -> None:
        expected = json.loads(
            (providers.APP_METADATA_DIR / "bitwarden.json").read_text(
                encoding="utf-8"
            )
        )
        with tempfile.TemporaryDirectory() as tmp, contextlib.chdir(tmp):
            metadata = providers.load_app_metadata("bitwarden")
            cert = providers.signing_cert_sha256("bitwarden")
        self.assertEqual(metadata["package"], expected["package"])
        self.assertIsNotNone(cert)
        self.assertEqual(len(cert), 64)


def _record(provider: str, success: bool, at: str, **identity) -> dict:
    return {
        "provider": provider,
        "success": success,
        "at": at,
        "run_id": "12345",
        "app": "youtube",
        "source": "morphe",
        **identity,
    }


class ProviderHealthIdempotencyTests(unittest.TestCase):
    """E3-02: applying the same outcomes twice yields identical state."""

    RECORDS = [
        _record("apkmirror", False, "2026-12-09T00:00:00+00:00"),
        _record("apkmirror", False, "2026-12-09T00:01:00+00:00"),
        _record("apkmirror", False, "2026-12-09T00:02:00+00:00"),
        _record("apkpure", True, "2026-12-09T00:03:00+00:00"),
    ]

    def test_double_application_is_a_no_op(self) -> None:
        state = provider_breaker.empty_state()
        provider_breaker.apply_outcome_records(state, self.RECORDS)
        after_first = copy.deepcopy(state)
        provider_breaker.apply_outcome_records(state, self.RECORDS)
        self.assertEqual(state, after_first)
        entry = state["providers"]["apkmirror"]
        self.assertEqual(entry["consecutive_failures"], 3)
        self.assertEqual(entry["total_failures"], 3)
        self.assertEqual(state["providers"]["apkpure"]["total_successes"], 1)
        self.assertEqual(len(state["applied_outcomes"]), 4)

    def test_new_records_still_apply_after_watermark(self) -> None:
        state = provider_breaker.empty_state()
        provider_breaker.apply_outcome_records(state, self.RECORDS)
        provider_breaker.apply_outcome_records(
            state,
            [_record("apkmirror", True, "2026-12-09T01:00:00+00:00")],
        )
        entry = state["providers"]["apkmirror"]
        self.assertEqual(entry["consecutive_failures"], 0)
        self.assertEqual(entry["total_successes"], 1)

    def test_watermark_prunes_entries_older_than_30_days(self) -> None:
        state = provider_breaker.empty_state()
        provider_breaker.apply_outcome_records(
            state, [_record("apkmirror", False, "2026-10-01T00:00:00+00:00")]
        )
        self.assertEqual(len(state["applied_outcomes"]), 1)
        provider_breaker.apply_outcome_records(
            state, [_record("apkpure", True, "2026-12-09T00:00:00+00:00")]
        )
        self.assertEqual(len(state["applied_outcomes"]), 1)
        remaining = next(iter(state["applied_outcomes"]))
        self.assertIn("apkpure", remaining)

    def test_fallback_apply_records_is_idempotent_on_disk(self) -> None:
        records = [
            {"provider": "softonic", "success": False,
             "at": "2026-12-09T00:00:00+00:00", "run_id": "999",
             "app": "app", "source": "src"},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            # P-86: HEALTH_FILE is repository-absolute, so name the
            # temp health file explicitly instead of relying on CWD.
            health_file = Path(tmp) / "provider-health-state.json"
            self.assertTrue(
                persist_provider_health.apply_records(
                    records, health_file=health_file
                )
            )
            self.assertFalse(
                persist_provider_health.apply_records(
                    records, health_file=health_file
                )
            )
            state = json.loads(health_file.read_text(encoding="utf-8"))
        self.assertEqual(
            state["providers"]["softonic"]["consecutive_failures"], 1
        )

    def test_flushed_records_carry_stable_identity(self) -> None:
        provider_breaker.reset_for_tests()
        try:
            with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(
                os.environ,
                {
                    "GITHUB_RUN_ID": "4242",
                    "PROVIDER_HEALTH_STATE_PATH": str(
                        Path(tmp) / "provider-health-state.json"
                    ),
                },
            ):
                provider_breaker.record_outcome("apkmirror", False)
                written = provider_breaker.flush_outcomes(
                    Path(tmp), "youtube", "morphe"
                )
                self.assertIsNotNone(written)
                records = json.loads(written.read_text(encoding="utf-8"))
        finally:
            provider_breaker.reset_for_tests()
        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertEqual(record["run_id"], "4242")
        self.assertEqual(record["app"], "youtube")
        self.assertEqual(record["source"], "morphe")
        self.assertEqual(
            provider_breaker.outcome_key(record),
            "4242|youtube|morphe|apkmirror|0|" + record["at"],
        )


if __name__ == "__main__":
    unittest.main()
