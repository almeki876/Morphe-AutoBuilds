"""Tests for the third-party audit round-3 security orders (fix-3B).

AC-02 pip hash pinning, AC-03 postgres digest pin, AC-04 shared log
redaction on the issue-reporting path, AC-06 curl credentials via
stdin config (never argv), and the draft_release pair filter that the
AC-01 build/download split relies on.
"""

from __future__ import annotations

import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import draft_release, report_build_failure
from src import local_gplaydl_dispenser
from src.redaction import redact_secrets

ROOT = Path(__file__).resolve().parent.parent


class RedactionTests(unittest.TestCase):
    def test_authorization_headers_are_masked(self) -> None:
        text = (
            'curl -H "Authorization: token ghp_abcdefghij0123456789abcd"\n'
            "Authorization: Bearer abc.def.ghi\n"
        )
        out = redact_secrets(text)
        self.assertNotIn("ghp_abcdefghij", out)
        self.assertNotIn("abc.def.ghi", out)
        self.assertIn("Authorization: token ***", out)
        self.assertIn("Authorization: Bearer ***", out)

    def test_bare_classic_pat_outside_header_context_is_masked(self) -> None:
        # R7-D-7: every other fixture places the token behind an
        # "Authorization:" header, where the header pattern masks it
        # first — so the standalone ghp_ pattern branch itself was
        # never discriminated (mutation M04: relaxing its minimum
        # length went undetected).  A bare token in a plain log line
        # can only be caught by that pattern.
        token = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"
        out = redact_secrets(f"nightly job leaked {token} into the log")
        self.assertNotIn(token, out)
        self.assertIn("***", out)

    def test_aas_and_oauth_tokens_are_masked(self) -> None:
        out = redact_secrets("minted aas_et/AbC-123_xYz and ya29.a0AfH6SMBx rest")
        self.assertNotIn("AbC-123_xYz", out)
        self.assertNotIn("a0AfH6SMBx", out)
        self.assertIn("aas_et/***", out)

    def test_token_parameters_and_assignments_are_masked(self) -> None:
        text = (
            "GET https://example.test/x?access_token=sekrit123&ok=1\n"
            "GPLAY_AAS_TOKEN=another-sekrit\n"
            "https://user:hunter2@example.test/path\n"
        )
        out = redact_secrets(text)
        self.assertNotIn("sekrit123", out)
        self.assertNotIn("another-sekrit", out)
        self.assertNotIn("hunter2", out)
        self.assertIn("ok=1", out)  # non-secret params survive

    def test_extra_secrets_are_masked_but_short_values_ignored(self) -> None:
        out = redact_secrets("value is topsecretvalue ok", ["topsecretvalue", "x"])
        self.assertNotIn("topsecretvalue", out)
        self.assertIn(" ok", out)

    def test_plain_log_lines_survive(self) -> None:
        line = "Downloaded base.apk (12,345 bytes) for version 1.2.3"
        self.assertEqual(redact_secrets(line), line)

    def test_pem_blocks_are_masked_wholesale(self) -> None:
        # RC3-02: the whole BEGIN..END block goes, not just the label.
        text = (
            "writing key:\n"
            "-----BEGIN PRIVATE KEY-----\n"
            "MIIEvwIBADANBgkqhkiG9w0BAQEFAASC\n"
            "BkwdSecretMaterialLine2abcdef=\n"
            "-----END PRIVATE KEY-----\n"
            "done\n"
        )
        out = redact_secrets(text)
        self.assertNotIn("MIIEvwIBADANBg", out)
        self.assertNotIn("BkwdSecretMaterial", out)
        self.assertNotIn("BEGIN PRIVATE KEY", out)
        self.assertIn("writing key:", out)
        self.assertIn("done", out)

    def test_jwts_are_masked(self) -> None:
        # RC3-02: eyJ-headed three-segment base64url tokens.
        jwt = (
            "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9"
            ".eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0"
            ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJVadQssw5c"
        )
        out = redact_secrets(f"got token {jwt} from server")
        self.assertNotIn("SflKxwRJSMeKKF2QT4", out)
        self.assertNotIn("eyJzdWIiOiIxMjM0", out)
        self.assertIn("from server", out)

    def test_jwt_like_version_strings_survive(self) -> None:
        # Dotted version names and hashes are not JWTs.
        line = "version 1.2.3 build 4.5.6-rc.7 published"
        self.assertEqual(redact_secrets(line), line)


class ReportRedactionTests(unittest.TestCase):
    def test_read_status_redacts_log_and_error_lines(self) -> None:
        body = (
            "app=myapp\nsource=mysrc\nstatus=failure\n"
            "traceback_or_error_tail<<EOF\n"
            "curl failed: Authorization: token ghp_abcdefghij0123456789abcd\n"
            "EOF\n"
            "error_lines<<EOF\n"
            "aas_et/SeCrEtTokenValue failed\n"
            "EOF\n"
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "status.txt"
            path.write_text(body, encoding="utf-8")
            values = report_build_failure._read_status(path)
        self.assertNotIn("ghp_abcdefghij", values["log"])
        self.assertNotIn("SeCrEtTokenValue", values["error_lines"])

    def test_dispenser_redact_uses_shared_helper(self) -> None:
        local_gplaydl_dispenser._known_secrets[:] = ["dispenser-minted-secret"]
        out = local_gplaydl_dispenser._redact(
            "boom: dispenser-minted-secret and aas_et/AbC123xYz"
        )
        self.assertNotIn("dispenser-minted-secret", out)
        self.assertNotIn("AbC123xYz", out)


class PinningTests(unittest.TestCase):
    def test_postgres_image_is_digest_pinned(self) -> None:
        self.assertRegex(
            local_gplaydl_dispenser.POSTGRES_IMAGE,
            r"^postgres:18-alpine@sha256:[0-9a-f]{64}$",
        )

    def test_requirements_are_hash_pinned(self) -> None:
        text = (ROOT / "requirements.txt").read_text(encoding="utf-8")
        entries = [
            line for line in text.splitlines()
            if line and not line.startswith((" ", "#"))
        ]
        self.assertGreaterEqual(len(entries), 40)
        for entry in entries:
            self.assertIn("==", entry)
        self.assertGreater(text.count("--hash=sha256:"), 100)

    def test_curl_credentials_never_in_argv_sources(self) -> None:
        for rel in (
            "scripts/download_all_tools.py",
            "scripts/update_patch_bundle_cache.py",
            "src/patch_bundle_cache.py",
        ):
            source = (ROOT / rel).read_text(encoding="utf-8")
            self.assertNotIn('f"Authorization: token', source, rel)
            self.assertIn('"--config", "-"', source, rel)


class DownloadAssetConfigTests(unittest.TestCase):
    def test_download_asset_passes_token_via_stdin_config(self) -> None:
        from scripts import download_all_tools

        with tempfile.TemporaryDirectory() as directory:
            dest = Path(directory) / "asset.bin"
            calls = []

            def fake_run(cmd, **kwargs):
                calls.append((cmd, kwargs))
                Path(cmd[-1]).write_bytes(b"payload")

                class Result:
                    returncode = 0
                    stderr = ""

                return Result()

            with mock.patch.object(
                download_all_tools.subprocess, "run", side_effect=fake_run
            ):
                ok = download_all_tools.download_asset(
                    "https://example.test/a", dest, token="sekrit-token"
                )
            self.assertTrue(ok)
            cmd, kwargs = calls[0]
            self.assertNotIn("sekrit-token", " ".join(cmd))
            self.assertIn("--config", cmd)
            self.assertIn("sekrit-token", kwargs["input"])
            self.assertEqual(dest.read_bytes(), b"payload")


class BuildDownloadSplitTests(unittest.TestCase):
    """AC-01: patch-execution legs hold no download credentials."""

    @classmethod
    def setUpClass(cls) -> None:
        import yaml

        cls.build = yaml.safe_load(
            (ROOT / ".github/workflows/build.yml").read_text(encoding="utf-8")
        )

    def test_build_legs_hold_no_download_credentials(self) -> None:
        import json

        build_text = json.dumps(self.build["jobs"]["build-apps"])
        for marker in ("GPLAY", "VIRUSTOTAL_API_KEY", "TS_OAUTH"):
            self.assertNotIn(marker, build_text)
        download_text = json.dumps(self.build["jobs"]["download-apps"])
        for marker in ("GPLAY_AAS_TOKEN", "VIRUSTOTAL_API_KEY", "TS_OAUTH"):
            self.assertIn(marker, download_text)

    def test_build_apk_step_env_has_no_token(self) -> None:
        steps = self.build["jobs"]["build-apps"]["steps"]
        build_step = next(s for s in steps if s.get("id") == "build-apk")
        env = build_step.get("env") or {}
        for key in env:
            self.assertNotIn("TOKEN", key)
            self.assertNotIn("CACHE", key)

    def test_build_legs_need_download_legs(self) -> None:
        self.assertIn("download-apps", self.build["jobs"]["build-apps"]["needs"])


class CollectPairFilterTests(unittest.TestCase):
    def test_pair_filter_restores_only_that_leg(self) -> None:
        contents = {
            "ci-transfer-base-input--aaa--s1--aaa.apk": b"aaa-apk",
            "ci-transfer-base-input--aaa--s1--manifest.json": b"{}",
            "ci-transfer-base-input--bbb--s2--bbb.apk": b"bbb-apk",
            "ci-transfer-download-status--aaa--s1--aaa-s1-download.txt": (
                b"status=success\n"
            ),
            "ci-transfer-download-status--bbb--s2--bbb-s2-download.txt": (
                b"status=failure\n"
            ),
        }

        def fake_download(_tag, _repo, name, destination):
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(contents[name])

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with mock.patch.object(
                draft_release, "list_asset_names", return_value=list(contents)
            ), mock.patch.object(
                draft_release, "release_info", return_value={"isDraft": True}
            ), mock.patch.object(
                draft_release, "download_asset", side_effect=fake_download
            ):
                collected = draft_release.collect_assets(
                    "2026.12.09.1200", "owner/repo", root,
                    only={"base-inputs", "download-results"},
                    pair=("aaa", "s1"),
                )
            restored = [str(p.relative_to(root)) for p in
                        collected["base-inputs"] + collected["download-results"]]
            self.assertTrue(restored)
            self.assertTrue(all("bbb" not in p for p in restored))
            self.assertTrue(
                (root / "base-input-artifacts/base-input-aaa-s1/aaa.apk").is_file()
            )


if __name__ == "__main__":
    unittest.main()
