"""Batch 8 (supply chain / isolation) regression tests.

P-07 child-env isolation, P-39 cache verification, P-41/P-79
credential handling, P-77 workflow-command neutralization, P-78
download URL validation, P-80 composite-action input handling, and
the workflow wiring for P-20 partial bumps / P-42 permissions.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src import console_output, tool_manifest, utils

ROOT = Path(__file__).resolve().parents[1]


class ChildEnvTests(unittest.TestCase):
    def test_credentials_stripped_innocent_names_kept(self) -> None:
        env = {
            "PATH": "/bin",
            "HOME": "/home/runner",
            "AUTHOR": "someone",
            "GITHUB_TOKEN": "x",
            "GH_TOKEN": "x",
            "BACKUP_REPO_TOKEN": "x",
            "GPLAY_AAS_TOKEN": "x",
            "MY_API_KEY": "x",
            "SOME_SECRET": "x",
            "DB_PASSWORD": "x",
            "PAT": "x",
            "SOURCE_TAGS_JSON": "{}",
        }
        cleaned = utils.sanitized_child_env(env)
        self.assertEqual(
            set(cleaned), {"PATH", "HOME", "AUTHOR", "SOURCE_TAGS_JSON"}
        )

    def test_run_process_child_sees_no_credentials(self) -> None:
        with patch.dict(
            os.environ, {"GITHUB_TOKEN": "sekret", "PATH": os.environ["PATH"]}
        ):
            lines: list[str] = []
            utils.run_process(
                [
                    "python3",
                    "-c",
                    "import os; print(os.environ.get('GITHUB_TOKEN', 'ABSENT'))",
                ],
                silent=True,
                on_output=lines.append,
            )
            output = "".join(lines)
        self.assertIn("ABSENT", output or "")
        self.assertNotIn("sekret", output or "")

    def test_importing_src_does_not_prepare_runtime_policy(self) -> None:
        init_source = (ROOT / "src" / "__init__.py").read_text(encoding="utf-8")
        self.assertNotIn("_upstream_policy.prepare_runtime_policy()", init_source)
        download_source = (ROOT / "scripts" / "download_apks.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("upstream_policy.prepare_runtime_policy()", download_source)


class UrlValidationTests(unittest.TestCase):
    def test_rejects_http_and_non_public(self) -> None:
        for url in (
            "http://example.com/app.apk",
            "https://127.0.0.1/app.apk",
            "https://10.0.0.5/app.apk",
            "https://[::1]/app.apk",
            "https://localhost/app.apk",
            "https://box.local/app.apk",
            "https://169.254.169.254/latest/meta-data",
            "ftp://example.com/app.apk",
        ):
            with self.assertRaises(ValueError, msg=url):
                utils.validate_public_https_url(url)

    def test_accepts_public_https(self) -> None:
        url = "https://cdn.example.com/app.apk?token=abc"
        self.assertEqual(utils.validate_public_https_url(url), url)


class WorkflowCommandTests(unittest.TestCase):
    def test_external_commands_neutralized(self) -> None:
        text = "::add-mask::x\n  ::warning::spoof\nnormal line\n"
        cleaned = console_output.neutralize_workflow_commands(text)
        for line in cleaned.splitlines():
            self.assertFalse(line.lstrip().startswith("::"), line)
        self.assertIn("normal line", cleaned)

    def test_run_logged_neutralizes(self) -> None:
        from scripts import run_logged

        self.assertTrue(run_logged._neutralize("::error::x\n").startswith("[external]"))
        self.assertEqual(run_logged._neutralize("plain\n"), "plain\n")


class CacheVerificationTests(unittest.TestCase):
    def test_manifest_digest_changes_with_asset_digest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "tools-manifest.json"
            data = json.loads(
                (ROOT / "tools-manifest.json").read_text(encoding="utf-8")
            )
            path.write_text(json.dumps(data), encoding="utf-8")
            first = tool_manifest.manifest_digest(path)
            tool = next(iter(data["tools"].values()))
            asset = next(iter(tool["assets"].values()))
            asset["sha256"] = "0" * 64
            path.write_text(json.dumps(data), encoding="utf-8")
            self.assertNotEqual(first, tool_manifest.manifest_digest(path))

    def test_cache_key_material_includes_manifest_digest(self) -> None:
        from scripts import resolve_build_tools

        material = resolve_build_tools.key_material({}, {"tool": "v1"})
        self.assertIn("__manifest_digest__", material)
        self.assertEqual(len(material["__manifest_digest__"]), 64)

    def test_verify_pinned_cache_rejects_corrupt_asset(self) -> None:
        from scripts import download_all_tools

        pins = tool_manifest.load_manifest()
        pin = next(iter(pins.values()))
        asset = next(iter(pin.assets.values()))
        with tempfile.TemporaryDirectory() as tmp:
            tools = Path(tmp)
            good = tools / asset.name
            # Corrupt bytes under a pinned name must be rejected and
            # deleted, never executed.
            good.write_bytes(b"corrupt")
            errors = download_all_tools.verify_pinned_cache(tools)
            self.assertTrue(errors)
            self.assertFalse(good.exists())
            # Unpinned files are left alone.
            other = tools / "patches-list.json"
            other.write_text("{}", encoding="utf-8")
            self.assertEqual(download_all_tools.verify_pinned_cache(tools), [])
            self.assertTrue(other.exists())

    def test_patches_list_never_reused_unverified(self) -> None:
        source = (ROOT / "scripts" / "download_all_tools.py").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("already exists: patches-list.json", source)
        self.assertIn("patches-list.json is not valid JSON", source)


class CredentialHandlingTests(unittest.TestCase):
    def test_register_child_env_excludes_admin_token(self) -> None:
        from scripts import register_google_play_secrets as register

        with patch.dict(
            os.environ,
            {"GPLAY_SECRET_ADMIN_TOKEN": "sekret", "PATH": "/bin"},
        ):
            env = register.child_env({"EXTRA": "1"})
        self.assertNotIn("GPLAY_SECRET_ADMIN_TOKEN", env)
        self.assertEqual(env.get("EXTRA"), "1")

    def test_dispenser_child_env_excludes_credentials(self) -> None:
        from src import local_gplaydl_dispenser as local

        with patch.dict(
            os.environ, {"GPLAY_AAS_TOKEN": "sekret", "PATH": "/bin"}
        ):
            env = local.child_env()
        self.assertNotIn("GPLAY_AAS_TOKEN", env)

    def test_no_postgres_password_in_argv(self) -> None:
        for relative in (
            "scripts/register_google_play_secrets.py",
            "src/local_gplaydl_dispenser.py",
        ):
            source = (ROOT / relative).read_text(encoding="utf-8")
            self.assertNotIn("POSTGRES_PASSWORD={", source, relative)
            self.assertNotIn('f"POSTGRES_PASSWORD=', source, relative)

    def test_backup_mirror_url_carries_no_token(self) -> None:
        from scripts import backup_cache_drafts

        url = backup_cache_drafts.build_mirror_url(
            "OkiAir914/Morphe-AutoBuilds", "sekret"
        )
        self.assertNotIn("sekret", url)
        self.assertEqual(
            url, "https://github.com/OkiAir914/Morphe-AutoBuilds.git"
        )

    def test_registration_url_not_posted_to_issue(self) -> None:
        source = (
            ROOT / "scripts" / "register_google_play_secrets.py"
        ).read_text(encoding="utf-8")
        self.assertNotIn("_open_registration_issue", source)
        self.assertIn("REGISTRATION_URL_WEBHOOK_URL", source)


class WorkflowWiringTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.build = (ROOT / ".github/workflows/build.yml").read_text(
            encoding="utf-8"
        )
        cls.operations = (
            ROOT / ".github/workflows/operations.yml"
        ).read_text(encoding="utf-8")

    def test_partial_bump_commits_and_issues(self) -> None:
        self.assertIn("exit_code == '4'", self.operations)
        self.assertIn("Smoke-Test Bumped Tool Manifest", self.operations)
        bump_commit = [
            line
            for line in self.operations.splitlines()
            if "bump pinned tool versions" in line
        ]
        self.assertTrue(bump_commit)
        self.assertNotIn("[skip ci]", bump_commit[0])

    def test_verify_pinned_cache_steps_present(self) -> None:
        self.assertEqual(self.build.count("--verify-pinned-cache"), 3)
        self.assertEqual(self.operations.count("--verify-pinned-cache"), 1)

    def test_unnecessary_contents_write_removed(self) -> None:
        import re

        for job in ("report-partial-patch-failures", "check-build-viability"):
            match = re.search(
                rf"^  {job}:\n(.*?)(?=^  [a-z0-9-]+:\n|\Z)",
                self.build,
                re.M | re.S,
            )
            self.assertIsNotNone(match, job)
            section = match.group(1)
            self.assertIn("contents: read", section, job)
            self.assertNotIn("contents: write", section, job)

    def test_pinned_detection_step_has_no_token(self) -> None:
        section = self.operations.split("Detect Version-Pinned Apps", 1)[1]
        section = section.split("- name:", 1)[0]
        self.assertNotIn("GITHUB_TOKEN", section)

    def test_composite_action_inputs_via_env(self) -> None:
        action = (
            ROOT / ".github/actions/setup-python-project/action.yml"
        ).read_text(encoding="utf-8")
        self.assertIn('REQUIREMENTS_FILE: ${{ inputs.requirements-file }}', action)
        self.assertIn('"$REQUIREMENTS_FILE"', action)
        for line in action.splitlines():
            if "run:" in line:
                self.assertNotIn("${{", line)


if __name__ == "__main__":
    unittest.main()
