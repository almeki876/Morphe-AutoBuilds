"""Reaudit2 security fix A regression tests.

H-2 (P-07): bundle-loading children must not inherit the runner
step-injection files (GITHUB_ENV / GITHUB_PATH / GITHUB_OUTPUT /
GITHUB_STEP_SUMMARY / GITHUB_STATE) or the ACTIONS_* service URLs,
through run_process or the Gboard options-create child.

M-1: the actionlint pin in configuration-check.yml must never be
shell-evaluated; manifest values are validated and read back as
plain key=value data.

M-3 (P-39): operations cache verification is fail-closed -- it is
not skipped when the download step fails, bundle loading requires
download + verification success, and the stage gate fails on any
verification outcome other than success.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

from src import utils

ROOT = Path(__file__).resolve().parents[1]

RUNNER_CONTROL = (
    "GITHUB_ENV",
    "GITHUB_PATH",
    "GITHUB_OUTPUT",
    "GITHUB_STEP_SUMMARY",
    "GITHUB_STATE",
    "ACTIONS_RUNTIME_URL",
    "ACTIONS_CACHE_URL",
    "ACTIONS_RESULTS_URL",
)


class RunnerControlEnvTests(unittest.TestCase):
    def test_runner_control_vars_stripped_innocent_kept(self) -> None:
        env = {name: "/tmp/runner-file" for name in RUNNER_CONTROL}
        env.update(
            {
                "PATH": "/bin",
                "HOME": "/home/runner",
                "GITHUB_REPOSITORY": "owner/repo",
                "GITHUB_SHA": "0" * 40,
                "RUNNER_TEMP": "/tmp",
                "SOURCE_TAGS_JSON": "{}",
            }
        )
        cleaned = utils.sanitized_child_env(env)
        for name in RUNNER_CONTROL:
            self.assertNotIn(name, cleaned, name)
        self.assertEqual(
            set(cleaned),
            {
                "PATH",
                "HOME",
                "GITHUB_REPOSITORY",
                "GITHUB_SHA",
                "RUNNER_TEMP",
                "SOURCE_TAGS_JSON",
            },
        )

    def test_run_process_child_sees_no_runner_control(self) -> None:
        injected = {name: f"/tmp/{name}" for name in RUNNER_CONTROL}
        with patch.dict(os.environ, injected):
            lines: list[str] = []
            utils.run_process(
                [
                    "python3",
                    "-c",
                    "import os; print(sorted(k for k in os.environ "
                    "if k in " + repr(set(RUNNER_CONTROL)) + "))",
                ],
                silent=True,
                on_output=lines.append,
            )
        self.assertEqual("".join(lines).strip(), "[]")

    def test_inherit_credentials_still_strips_runner_control(self) -> None:
        # Opting in to credentials is not opting in to the runner
        # step-injection files.
        with patch.dict(
            os.environ,
            {"GITHUB_TOKEN": "sekret", "GITHUB_PATH": "/tmp/path-file"},
        ):
            lines: list[str] = []
            utils.run_process(
                [
                    "python3",
                    "-c",
                    "import os; print(os.environ.get('GITHUB_TOKEN'), "
                    "os.environ.get('GITHUB_PATH', 'ABSENT'))",
                ],
                silent=True,
                on_output=lines.append,
                inherit_credentials=True,
            )
        self.assertEqual("".join(lines).strip(), "sekret ABSENT")

    def test_gboard_options_create_child_env_sanitized(self) -> None:
        from src import gboard_multi

        captured: dict = {}

        def fake_run(command, **kwargs):
            captured.update(kwargs)
            out = Path(command[command.index("--out") + 1])
            entries = [
                {
                    "meta": {"source": "primary.mpp"},
                    # _pin_jason_identity requires the rename patch.
                    "patches": {"Package Rename": {"enabled": True, "options": {}}},
                },
                *(
                    {"meta": {"source": f"{source}.mpp"}, "patches": {}}
                    for source in gboard_multi.EXTRA_SOURCES
                ),
            ]
            out.write_text(json.dumps(entries), encoding="utf-8")
            return subprocess.CompletedProcess(command, 0, "", "")

        with patch.dict(
            os.environ,
            {"GITHUB_ENV": "/tmp/env-file", "GITHUB_TOKEN": "sekret"},
        ), patch.object(
            gboard_multi.subprocess, "run", side_effect=fake_run
        ), patch.object(
            gboard_multi, "_effective_selection", return_value=set()
        ):
            gboard_multi._create_options_file(
                ["java", "-jar", "cli.jar", "patch"],
                Path("primary.mpp"),
                # Derive from EXTRA_SOURCES so adding a supplemental
                # source cannot stale this fixture (2026-12-26).
                {
                    source: Path(f"{source}.mpp")
                    for source in gboard_multi.EXTRA_SOURCES
                },
            )
        env = captured.get("env") or {}
        self.assertNotIn("GITHUB_ENV", env)
        self.assertNotIn("GITHUB_TOKEN", env)


def _install_actionlint_block() -> str:
    data = yaml.safe_load(
        (ROOT / ".github/workflows/configuration-check.yml").read_text(
            encoding="utf-8"
        )
    )
    for job in data["jobs"].values():
        for step in job.get("steps") or []:
            if step.get("name") == "Install actionlint":
                return step["run"]
    raise AssertionError("Install actionlint step not found")


class ActionlintPinTests(unittest.TestCase):
    def test_pin_is_never_sourced(self) -> None:
        block = _install_actionlint_block()
        self.assertNotIn(". /tmp/actionlint-pin.env", block)
        self.assertNotIn("source ", block)
        self.assertNotIn("eval", block)
        # Validation allowlists and the data-only read-back.
        self.assertIn("[A-Za-z0-9][A-Za-z0-9._-]*", block)
        self.assertIn("[0-9a-f]{64}", block)
        self.assertIn('parts.hostname != "github.com"', block)
        self.assertIn("while IFS='=' read -r key value", block)
        self.assertIn(
            'curl -fsSL --retry 5 --retry-all-errors --retry-delay 10 '
            '--retry-max-time 120 -o "$archive" -- "$ACTIONLINT_URL"',
            block)

    def _run_block(self, manifest: dict, archive_bytes: bytes | None):
        """Run the extracted install block in a temp dir.

        curl is stubbed to copy a prepared archive; everything
        else (validation, read-back, sha256sum, tar) is real.
        Returns (returncode, output, workdir Path, curl_called).
        """
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        work = Path(tmp.name)
        (work / "tools-manifest.json").write_text(
            json.dumps(manifest), encoding="utf-8"
        )
        bindir = work / "bin"
        bindir.mkdir()
        curl_log = work / "curl-called"
        prepared = work / "prepared.tar.gz"
        if archive_bytes is not None:
            prepared.write_bytes(archive_bytes)
        stub = bindir / "curl"
        stub.write_text(
            "#!/bin/sh\n"
            f"touch {curl_log}\n"
            'out=""\n'
            'while [ $# -gt 0 ]; do\n'
            '  if [ "$1" = "-o" ]; then out="$2"; fi\n'
            "  shift\n"
            "done\n"
            f'cp {prepared} "$out"\n',
            encoding="utf-8",
        )
        stub.chmod(0o755)
        # Redirect the block's /tmp paths into the sandbox.
        script = (
            _install_actionlint_block()
            .replace("/tmp/", f"{work}/")
            .replace("-C /tmp ", f"-C {work} ")
        )
        env = dict(os.environ)
        env["PATH"] = f"{bindir}:{env['PATH']}"
        result = subprocess.run(
            ["bash", "-e", "-c", script],
            cwd=work,
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        return result, work, curl_log.exists()

    @staticmethod
    def _manifest(name: str, url: str, sha256: str) -> dict:
        return {
            "tools": {
                "actionlint": {
                    "assets": {name: {"url": url, "sha256": sha256}}
                }
            }
        }

    def test_malicious_asset_name_rejected_not_executed(self) -> None:
        manifest = self._manifest(
            "x$(touch PWNED).tar.gz",
            "https://github.com/rhysd/actionlint/releases/download/"
            "v1/x.tar.gz",
            "0" * 64,
        )
        result, work, curl_called = self._run_block(manifest, None)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertFalse((work / "PWNED").exists())
        self.assertFalse(curl_called)

    def test_malicious_url_and_sha_rejected(self) -> None:
        name = "actionlint_1.7.12_linux_amd64.tar.gz"
        cases = (
            # Non-GitHub host.
            (f"https://evil.example/{name}", "0" * 64),
            # http downgrade.
            (f"http://github.com/rhysd/actionlint/{name}", "0" * 64),
            # URL does not end with the pinned asset name.
            ("https://github.com/rhysd/actionlint/other.tar.gz", "0" * 64),
            # Shell metacharacters in the digest.
            (f"https://github.com/rhysd/actionlint/{name}", "$(id)" + "0" * 59),
        )
        for url, sha256 in cases:
            with self.subTest(url=url, sha256=sha256):
                result, _work, curl_called = self._run_block(
                    self._manifest(name, url, sha256), None
                )
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertFalse(curl_called)

    def test_valid_pin_installs(self) -> None:
        name = "actionlint_1.7.12_linux_amd64.tar.gz"
        payload = b"#!/bin/sh\necho actionlint-stub\n"
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
            info = tarfile.TarInfo("actionlint")
            info.size = len(payload)
            info.mode = 0o755
            tar.addfile(info, io.BytesIO(payload))
        archive = buffer.getvalue()
        manifest = self._manifest(
            name,
            "https://github.com/rhysd/actionlint/releases/download/"
            f"v1.7.12/{name}",
            hashlib.sha256(archive).hexdigest(),
        )
        result, _work, curl_called = self._run_block(manifest, archive)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(curl_called)
        self.assertIn("actionlint-stub", result.stdout)


class OperationsCacheVerifyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        data = yaml.safe_load(
            (ROOT / ".github/workflows/operations.yml").read_text(
                encoding="utf-8"
            )
        )
        cls.steps = {}
        for job in data["jobs"].values():
            for step in job.get("steps") or []:
                if step.get("id"):
                    cls.steps[step["id"]] = step

    def test_verify_runs_even_when_download_failed(self) -> None:
        verify = self.steps["verify-pinned-cache"]
        self.assertEqual(
            verify["if"], "${{ steps.depth.outputs.heavy == 'true' }}"
        )
        self.assertNotIn("dl-cli", verify["if"])
        # No continue-on-error: verification failure fails the job.
        self.assertNotIn("continue-on-error", verify)

    def test_bundle_loading_requires_download_and_verify(self) -> None:
        pinned_if = self.steps["pinned"]["if"]
        self.assertIn("steps.dl-cli.outcome == 'success'", pinned_if)
        self.assertIn(
            "steps.verify-pinned-cache.outcome == 'success'", pinned_if
        )

    def test_cache_save_requires_verify_success(self) -> None:
        # Find the save step by its action (it has no id).
        data = yaml.safe_load(
            (ROOT / ".github/workflows/operations.yml").read_text(
                encoding="utf-8"
            )
        )
        save_ifs = [
            step["if"]
            for job in data["jobs"].values()
            for step in job.get("steps") or []
            if str(step.get("uses", "")).startswith("actions/cache/save")
            and "dl-cli" in str(step.get("if", ""))
        ]
        self.assertEqual(len(save_ifs), 1)
        self.assertIn(
            "steps.verify-pinned-cache.outcome == 'success'", save_ifs[0]
        )

    def test_dispenser_not_run_when_pinned_skipped(self) -> None:
        self.assertIn(
            "steps.pinned.outcome != 'skipped'", self.steps["dispenser"]["if"]
        )

    def test_stage_gate_fails_on_unverified_or_skipped(self) -> None:
        gate = self.steps["stage-gate"]
        self.assertEqual(
            gate["env"]["VERIFY_OUTCOME"],
            "${{ steps.verify-pinned-cache.outcome }}",
        )
        self.assertIn('[ "$VERIFY_OUTCOME" != "success" ]', gate["run"])
        self.assertIn("pinned-cache-verify", gate["run"])
        self.assertIn('[ "$PINNED_OUTCOME" = "skipped" ]', gate["run"])
        self.assertIn("pinned-detection-skipped", gate["run"])


if __name__ == "__main__":
    unittest.main()
