"""HQ-S batch: FC-M-04 / HQ-M-70, FC-H-02 (code half), HQ-M-69, FC-L-04 helper.

Discriminating tests: each fails on the pre-fix tree -- the shared
redactor had no bare-e-mail pattern, no standalone-Bearer pattern
and no EMAIL in the assignment-name class; archive_job_logs tarred
raw log bytes; record_build_status embedded raw log excerpts in
its payloads; scripts/redact_text.py did not exist.
"""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from scripts import archive_job_logs, record_build_status as status  # noqa: E402
from src.redaction import redact_secrets  # noqa: E402

EMAIL = "ci-runner@example.test"
BEARER_VALUE = "AbCdEfGh12345678"


class RedactorGapTests(unittest.TestCase):
    """FC-M-04 / HQ-M-70: the three missing pattern classes."""

    def test_bare_email_address_is_masked(self) -> None:
        out = redact_secrets(f"signed in as {EMAIL} for the download")
        self.assertNotIn(EMAIL, out)
        self.assertNotIn("ci-runner", out)
        self.assertIn("signed in as ***", out)

    def test_standalone_bearer_token_is_masked(self) -> None:
        out = redact_secrets(f"sending Bearer {BEARER_VALUE} to the API")
        self.assertNotIn(BEARER_VALUE, out)
        self.assertIn("Bearer ***", out)

    def test_gplay_email_assignment_is_masked(self) -> None:
        out = redact_secrets(f"GPLAY_EMAIL={EMAIL}")
        self.assertNotIn(EMAIL, out)
        self.assertEqual(out, "GPLAY_EMAIL=***")

    def test_gplay_email_json_assignment_is_masked(self) -> None:
        out = redact_secrets(f'"GPLAY_EMAIL": "{EMAIL}"')
        self.assertNotIn(EMAIL, out)
        self.assertIn("***", out)

    def test_email_prose_and_versions_survive(self) -> None:
        # The new patterns must not eat ordinary log text.
        for line in (
            "Downloaded base.apk (12,345 bytes) for version 1.2.3",
            "the Bearer of bad news arrived",
            "contact the maintainer at example dot com",
        ):
            self.assertEqual(redact_secrets(line), line)


class ArchiveRedactionTests(unittest.TestCase):
    """FC-H-02 (code half): bundles hold redacted copies only."""

    def test_add_redacted_masks_log_content(self) -> None:
        secret_line = (
            f"GPLAY_EMAIL={EMAIL}\n"
            f"sending Bearer {BEARER_VALUE}\n"
            f"signed in as {EMAIL}\n"
            "plain progress line\n"
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            log = root / "build.log"
            log.write_text(secret_line, encoding="utf-8")
            bundle = root / "bundle.tar.gz"
            with tarfile.open(bundle, "w:gz") as tar:
                archive_job_logs._add_redacted(tar, root / "staging", log)
            with tarfile.open(bundle) as tar:
                names = tar.getnames()
                member = tar.extractfile(names[0])
                archived = member.read().decode("utf-8")
            # The workspace original is untouched.
            self.assertEqual(log.read_text(encoding="utf-8"), secret_line)
        self.assertTrue(names[0].endswith("build.log"))
        self.assertNotIn(EMAIL, archived)
        self.assertNotIn(BEARER_VALUE, archived)
        self.assertIn("GPLAY_EMAIL=***", archived)
        self.assertIn("Bearer ***", archived)
        self.assertIn("plain progress line", archived)

    def test_archive_flow_uploads_only_redacted_bundles(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cwd = Path.cwd()
            os.chdir(root)
            try:
                (root / "download.log").write_text(
                    f"GPLAY_EMAIL={EMAIL}\nall good\n", encoding="utf-8"
                )
                uploaded: dict[str, bytes] = {}

                def fake_upload(_tag, _repo, items):
                    for bundle, _name in items:
                        uploaded[Path(bundle).name] = Path(bundle).read_bytes()
                    return [Path(b).name for b, _n in items]

                env = {
                    "GITHUB_REPOSITORY": "owner/repo",
                    "APP_NAME": "myapp",
                    "SOURCE": "mysrc",
                    "GITHUB_RUN_ID": "42",
                    "GITHUB_RUN_ATTEMPT": "1",
                }
                with mock.patch.dict(os.environ, env), mock.patch.object(
                    archive_job_logs.draft_release, "ensure_draft", lambda *a, **k: None
                ), mock.patch.object(
                    archive_job_logs.draft_release, "upload_assets", fake_upload
                ), mock.patch.object(
                    archive_job_logs.draft_release,
                    "release_info",
                    return_value={"assets": []},
                ):
                    archive_job_logs._archive()
            finally:
                os.chdir(cwd)
        self.assertEqual(len(uploaded), 1)
        bundle_bytes = next(iter(uploaded.values()))
        with tarfile.open(fileobj=io.BytesIO(bundle_bytes)) as tar:
            archived = tar.extractfile("download.log").read().decode("utf-8")
        self.assertNotIn(EMAIL, archived)
        self.assertIn("all good", archived)


class RecordBuildStatusRedactionTests(unittest.TestCase):
    """FC-H-02 / HQ-M-69: payloads are redacted at creation."""

    def test_tail_text_is_redacted(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "build.log"
            log.write_text(
                f"first\nGPLAY_EMAIL={EMAIL}\nlast error line\n", encoding="utf-8"
            )
            out = status.tail_text(log, 80)
        self.assertNotIn(EMAIL, out)
        self.assertIn("GPLAY_EMAIL=***", out)

    def test_error_lines_are_redacted(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "build.log"
            log.write_text(
                f"error: download failed for {EMAIL}\ninfo: fine\n",
                encoding="utf-8",
            )
            out = status.error_lines(log)
        self.assertEqual(len(out), 1)
        self.assertNotIn(EMAIL, out)

    def test_main_writes_redacted_status_and_json_payloads(self) -> None:
        secret_log = (
            f"INFO start\nerror: GPLAY_EMAIL={EMAIL} rejected\n"
            f"sending Bearer {BEARER_VALUE}\n"
        )
        env = {
            "APP_NAME": "myapp",
            "SOURCE": "mysrc",
            "SOURCE_NAME": "My Source",
            "BUILD_STATUS": "failure",
            "RUN_URL": "https://example.test/runs/1",
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cwd = Path.cwd()
            os.chdir(root)
            try:
                (root / "build.log").write_text(secret_log, encoding="utf-8")
                metadata = root / "build-metadata"
                metadata.mkdir()
                (metadata / "build-report.json").write_text(
                    json.dumps(
                        {
                            "source": "mysrc",
                            "status": "failure",
                            "applied_patches": [],
                            "feature_failures": [
                                {
                                    "name": "Some patch",
                                    "reason": f"auth failed for {EMAIL}",
                                }
                            ],
                        }
                    ),
                    encoding="utf-8",
                )
                with mock.patch.dict(os.environ, env):
                    result = status.main()
                txt = (root / "build-status" / "myapp-mysrc-build.txt").read_text(
                    encoding="utf-8"
                )
                payload = (root / "build-status" / "myapp-mysrc.json").read_text(
                    encoding="utf-8"
                )
            finally:
                os.chdir(cwd)
        self.assertEqual(result, 0)
        for body in (txt, payload):
            self.assertNotIn(EMAIL, body)
            self.assertNotIn(BEARER_VALUE, body)
        self.assertIn("GPLAY_EMAIL=***", txt)


class RedactTextHelperTests(unittest.TestCase):
    """FC-L-04 helper: the stdin filter workflows will pipe through."""

    def test_helper_masks_all_three_gap_shapes(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "redact_text.py")],
            input=(
                f"::error::GPLAY_EMAIL={EMAIL} Bearer {BEARER_VALUE} "
                f"for {EMAIL}\n"
            ),
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertNotIn(EMAIL, proc.stdout)
        self.assertNotIn(BEARER_VALUE, proc.stdout)
        self.assertIn("::error::", proc.stdout)
        self.assertIn("GPLAY_EMAIL=***", proc.stdout)


if __name__ == "__main__":
    unittest.main()
