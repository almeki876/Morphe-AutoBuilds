"""Round-9 remediation tests (R9-B-01, RC9-01, RC9-02, A9-01, A9-03).

Each test is written to fail on the pre-fix tree, not merely to
assert a string:
- the bare-Python probes execute the real scripts under a
  site-packages-free interpreter (``-S``), so a reintroduced
  ``from src import ...`` dies with ModuleNotFoundError;
- the aapt tests install a fake SDK with a newer build-tools
  version and a PATH binary, so a PATH/highest-version finder
  returns the wrong tool;
- the JDK test models actions/cache restore semantics against the
  workflow's actual restore config, so re-adding ``restore-keys``
  turns the month-rollover miss into a prefix hit.
"""

import contextlib
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

from scripts import validate_repository
from scripts.check_push_tree import check_tree

REPO_ROOT = Path(__file__).resolve().parent.parent

WORKFLOW = REPO_ROOT / ".github" / "workflows" / "build.yml"
OPERATIONS = REPO_ROOT / ".github" / "workflows" / "operations.yml"


def _bare_env() -> dict:
    """Environment for a bare-Python probe: no PYTHONPATH leakage."""
    return {
        key: value
        for key, value in os.environ.items()
        if key not in ("PYTHONPATH", "PYTHONSTARTUP")
    }


class NoDepsImportTests(unittest.TestCase):
    def _run_bare(self, script: Path) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-S", str(script), "--help"],
            cwd=REPO_ROOT,
            env=_bare_env(),
            capture_output=True,
            text=True,
            timeout=30,
        )

    def test_archive_job_logs_runs_under_bare_python(self) -> None:
        # R9-B-01 / R9-E-01: the upload-build-outputs job installs no
        # project dependencies, so this script must exit 0 with a
        # stdlib-only interpreter.  On the pre-fix tree it died at
        # import (ModuleNotFoundError: curl_cffi, exit 1).
        result = self._run_bare(REPO_ROOT / "scripts" / "archive_job_logs.py")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_persist_provider_health_runs_under_bare_python(self) -> None:
        # Same class as R9-B-01, not flagged by the round-9 auditors:
        # persist_provider_health.py imported `src.provider_breaker`
        # in the no-deps persist-provider-health job.
        result = self._run_bare(
            REPO_ROOT / "scripts" / "persist_provider_health.py"
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_no_src_package_import_in_no_deps_scripts(self) -> None:
        # Regression guard: the two fixed scripts must never again
        # import the src package at top level — that is what pulls
        # curl_cffi/PyGithub in through src/__init__.py.  The check
        # looks for a real import statement, not the phrase (the
        # docstrings mention the forbidden form in prose).
        import_re = re.compile(r"^\s*(?:from src import|import src)\b", re.M)
        for name in ("archive_job_logs.py", "persist_provider_health.py"):
            text = (REPO_ROOT / "scripts" / name).read_text(encoding="utf-8")
            self.assertIsNone(import_re.search(text), name)

    def test_validator_catches_src_import_regression(self) -> None:
        # The validate_repository no-deps check must flag a script
        # that stops importing bare, and pass one that stays clean.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            workflows = root / ".github" / "workflows"
            scripts = root / "scripts"
            workflows.mkdir(parents=True)
            scripts.mkdir(parents=True)
            (scripts / "bad.py").write_text(
                "import definitely_missing_module_xyz\n", encoding="utf-8"
            )
            (scripts / "good.py").write_text(
                "import json\n", encoding="utf-8"
            )
            (workflows / "check.yml").write_text(
                "name: check\non: push\njobs:\n"
                "  leg:\n"
                "    runs-on: ubuntu-24.04\n"
                "    steps:\n"
                "      - name: Setup Python\n"
                "        uses: ./.github/actions/setup-python-project\n"
                "        with:\n"
                "          install-dependencies: 'false'\n"
                "      - name: Run scripts\n"
                "        run: |\n"
                "          python3 scripts/bad.py\n"
                "          python3 scripts/good.py\n",
                encoding="utf-8",
            )
            with mock.patch.object(validate_repository, "ROOT", root):
                validation = validate_repository.Validation()
                validate_repository._validate_no_deps_scripts(validation)
            self.assertEqual(len(validation.errors), 1, validation.errors)
            self.assertIn("bad.py", validation.errors[0])
            self.assertNotIn("good.py", validation.errors[0])

    def test_validator_passes_on_real_tree(self) -> None:
        validation = validate_repository.Validation()
        validate_repository._validate_no_deps_scripts(validation)
        self.assertEqual(validation.errors, [])


def _install_fake_sdk(directory: str) -> Path:
    """Fake SDK with a pinned 36.0.0 and a newer 37.0.0 build-tools."""
    sdk = Path(directory) / "sdk"
    for version, names in (
        ("36.0.0", ("aapt", "aapt2")),
        ("37.0.0", ("aapt", "aapt2")),
    ):
        for name in names:
            tool = sdk / "build-tools" / version / name
            tool.parent.mkdir(parents=True, exist_ok=True)
            tool.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            tool.chmod(tool.stat().st_mode | stat.S_IXUSR)
    return sdk


@contextlib.contextmanager
def _patched_sdk_env(sdk: Path):
    """Hermetic SDK environment for the aapt pin tests.

    FB-03 fixed the root cause in product code: ``MORPHE_SDK_ROOTS``
    is now an explicit override that, when set, is the ONLY source
    for ``apk_identity._sdk_roots()`` -- the host's ANDROID_HOME /
    ANDROID_SDK_ROOT and the well-known default path are all ignored,
    so the fake/empty SDK is the only root by construction without
    stubbing the function.  The ANDROID_* vars are still set for any
    direct reader.  ``apk_language._find_aapt`` goes through the
    same seam via ``apk_identity.pinned_build_tools_dirs()``.
    (Pre-FB-03 this helper had to stub ``_sdk_roots`` itself because
    the function unconditionally appended
    ``/usr/local/lib/android/sdk``, which exists on GitHub runners
    and leaked the host SDK into these tests -- Repository
    Validation run 48451305285.)
    """
    with mock.patch.dict(
        os.environ,
        {
            "ANDROID_HOME": str(sdk),
            "ANDROID_SDK_ROOT": str(sdk),
            "MORPHE_SDK_ROOTS": str(sdk),
        },
    ):
        yield


class AaptPinTests(unittest.TestCase):
    def test_find_aapt_uses_pinned_version_only(self) -> None:
        # RC9-01: apk_identity prefers aapt, but only from the pinned
        # 36.0.0 directory — the PATH binary and the newer 37.0.0
        # directory must both be ignored.  On the pre-fix tree the
        # PATH binary won (shutil.which first).
        from src import apk_identity

        with tempfile.TemporaryDirectory() as directory:
            sdk = _install_fake_sdk(directory)
            path_dir = Path(directory) / "bin"
            path_dir.mkdir()
            stray = path_dir / "aapt2"
            stray.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            stray.chmod(stray.stat().st_mode | stat.S_IXUSR)
            env = dict(os.environ)
            env["PATH"] = str(path_dir) + os.pathsep + env.get("PATH", "")
            # The snapshot above carries the host's ANDROID_HOME /
            # ANDROID_SDK_ROOT; point them at the fake SDK too, so
            # re-applying the snapshot cannot reintroduce a host SDK.
            env["ANDROID_HOME"] = str(sdk)
            env["ANDROID_SDK_ROOT"] = str(sdk)
            env["MORPHE_SDK_ROOTS"] = str(sdk)
            with _patched_sdk_env(sdk), mock.patch.dict(os.environ, env):
                self.assertEqual(
                    apk_identity.find_aapt(),
                    str(sdk / "build-tools" / "36.0.0" / "aapt"),
                )

    def test_find_aapt_returns_none_when_pinned_version_absent(self) -> None:
        # No 36.0.0 directory: fail closed instead of falling back to
        # the newer version or PATH.
        from src import apk_identity

        with tempfile.TemporaryDirectory() as directory:
            sdk = Path(directory) / "sdk"
            tool = sdk / "build-tools" / "37.0.0" / "aapt2"
            tool.parent.mkdir(parents=True)
            tool.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            with _patched_sdk_env(sdk):
                self.assertIsNone(apk_identity.find_aapt())

    def test_apk_language_finder_prefers_pinned_aapt2(self) -> None:
        # RC9-01: apk_language prefers aapt2, still pinned-only.
        from src import apk_language

        with tempfile.TemporaryDirectory() as directory:
            sdk = _install_fake_sdk(directory)
            with _patched_sdk_env(sdk):
                self.assertEqual(
                    apk_language._find_aapt(),
                    str(sdk / "build-tools" / "36.0.0" / "aapt2"),
                )

    def test_apk_language_finder_returns_none_when_pinned_absent(self) -> None:
        from src import apk_language

        with tempfile.TemporaryDirectory() as directory:
            sdk = Path(directory) / "sdk"
            tool = sdk / "build-tools" / "37.0.0" / "aapt2"
            tool.parent.mkdir(parents=True)
            tool.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            with _patched_sdk_env(sdk):
                self.assertIsNone(apk_language._find_aapt())


class SdkRootsPrecedenceTests(unittest.TestCase):
    """FB-03: SDK root resolution is environment-controllable.

    These exercise the real ``_sdk_roots`` (no stubbing): the seam
    the hermetic pin tests above rely on must itself be pinned down.
    """

    def test_override_is_the_only_source(self) -> None:
        from src import apk_identity

        env = {
            "MORPHE_SDK_ROOTS": os.pathsep.join(("/sdk-a", "/sdk-b")),
            "ANDROID_HOME": "/ignored",
            "ANDROID_SDK_ROOT": "/also-ignored",
        }
        with mock.patch.dict(os.environ, env, clear=True):
            self.assertEqual(
                apk_identity._sdk_roots(), [Path("/sdk-a"), Path("/sdk-b")]
            )

    def test_env_roots_are_authoritative_no_default_appended(self) -> None:
        from src import apk_identity

        env = {"ANDROID_HOME": "/env-sdk", "ANDROID_SDK_ROOT": "/env-sdk-2"}
        with mock.patch.dict(os.environ, env, clear=True):
            roots = apk_identity._sdk_roots()
        self.assertEqual(roots, [Path("/env-sdk"), Path("/env-sdk-2")])
        self.assertNotIn(Path("/usr/local/lib/android/sdk"), roots)

    def test_duplicate_env_roots_are_deduplicated(self) -> None:
        from src import apk_identity

        env = {"ANDROID_HOME": "/same", "ANDROID_SDK_ROOT": "/same"}
        with mock.patch.dict(os.environ, env, clear=True):
            self.assertEqual(apk_identity._sdk_roots(), [Path("/same")])

    def test_default_is_fallback_only_when_nothing_set(self) -> None:
        from src import apk_identity

        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(
                apk_identity._sdk_roots(),
                [Path("/usr/local/lib/android/sdk")],
            )

    def test_empty_override_resolves_to_no_roots(self) -> None:
        from src import apk_identity

        with mock.patch.dict(
            os.environ, {"MORPHE_SDK_ROOTS": ""}, clear=True
        ):
            self.assertEqual(apk_identity._sdk_roots(), [])
            self.assertIsNone(apk_identity.find_apksigner())


def _job_steps(workflow: dict, job: str) -> list:
    return workflow["jobs"][job]["steps"]


class RedactionWiringTests(unittest.TestCase):
    def test_provider_health_report_is_redacted_before_publication(self) -> None:
        # RC9-02: the redaction step must run before both consumers
        # of provider-health.md (step summary and public issue).
        workflow = yaml.safe_load(OPERATIONS.read_text(encoding="utf-8"))
        steps = _job_steps(workflow, "provider-health")
        names = [step.get("name") for step in steps]
        redact = names.index("Redact Provider Health Report")
        self.assertLess(redact, names.index("Publish Health Summary"))
        self.assertLess(redact, names.index("Open or Update Health Issue"))
        run = steps[redact]["run"]
        self.assertIn("python3 src/redaction.py < provider-health.md", run)

    def test_verify_problems_is_redacted_before_issue(self) -> None:
        # RC9-02: within the Issue step, the redaction must precede
        # the first gh issue call that publishes the report.
        workflow = yaml.safe_load(OPERATIONS.read_text(encoding="utf-8"))
        steps = _job_steps(workflow, "verify-download-links")
        step = next(
            step
            for step in steps
            if step.get("name") == "Open or Update Issue for Unrepairable Problems"
        )
        run = step["run"]
        redact_at = run.index("python3 src/redaction.py < verify-problems.md")
        self.assertLess(redact_at, run.index("gh issue"))

    def test_redaction_filter_masks_a_secret_in_a_report(self) -> None:
        # The exact filter command the workflow runs must mask a
        # secret carried in a provider-style error string.
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / "provider-health.md"
            report.write_text(
                "provider-a: request failed (token ghp_0123456789abcdef0123456789abcdef0123)\n",
                encoding="utf-8",
            )
            result = subprocess.run(
                [sys.executable, "src/redaction.py"],
                stdin=report.open(encoding="utf-8"),
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn("ghp_0123456789abcdef0123456789abcdef0123", result.stdout)
            self.assertIn("***", result.stdout)


def _restore_result(cache_keys: set, key: str, restore_keys: list) -> str:
    """Model of actions/cache restore semantics: exact key, then the
    first prefix match, else a miss."""
    if key in cache_keys:
        return "exact"
    for prefix in restore_keys:
        for candidate in sorted(cache_keys):
            if candidate.startswith(prefix):
                return "prefix"
    return "miss"


class JDKRotationTests(unittest.TestCase):
    def _jdk_restore_steps(self) -> list:
        workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
        found = []
        for job in ("download-apps", "build-apps"):
            for step in _job_steps(workflow, job):
                if step.get("name") == "Restore Cached Temurin JDK":
                    found.append(step)
        self.assertEqual(len(found), 2, "both matrix jobs must restore the JDK")
        return found

    def test_jdk_restore_has_no_prefix_fallback(self) -> None:
        # A9-01: exact-key only — a restore-keys prefix fallback
        # would restore last month's JDK at a month rollover.
        for step in self._jdk_restore_steps():
            self.assertNotIn("restore-keys", step["with"])
            self.assertIn(
                "temurin-jdk-21-",
                step["with"]["key"],
            )

    def test_month_rollover_misses_without_restore_keys(self) -> None:
        # A9-01: with the workflow's actual restore config and a
        # cache holding only last month's entry, the restore must
        # miss — that is what makes the monthly rotation happen.
        # Control: re-adding the prefix fallback turns it into a
        # hit, so this test fails if restore-keys returns.
        step = self._jdk_restore_steps()[0]
        template = step["with"]["key"]
        current = template.replace("${{ runner.os }}", "Linux").replace(
            "${{ steps.jdk-cache-month.outputs.month }}", "2026-12"
        )
        last_month = template.replace("${{ runner.os }}", "Linux").replace(
            "${{ steps.jdk-cache-month.outputs.month }}", "2026-11"
        )
        cache = {last_month}
        restore_keys = step["with"].get("restore-keys", [])
        if isinstance(restore_keys, str):
            restore_keys = [restore_keys]
        self.assertEqual(_restore_result(cache, current, restore_keys), "miss")
        self.assertEqual(
            _restore_result(cache, current, ["temurin-jdk-21-"]), "prefix"
        )


class PushHygieneTests(unittest.TestCase):
    # Known run-generated byproducts that legitimately appear in a
    # working tree during a build/test run and are gitignored, so
    # they can never be staged into a push: the excluded-pairs
    # hand-off (scripts/check_release_assets.py /
    # scripts/create_release.py) and the default base-APK cache
    # directory (src/apk_cache.py CACHE_DIR).  The staging-tree CLI
    # stays strict and keeps rejecting them; only this real-tree
    # test tolerates them.  vt-usage-delta.json is deliberately NOT
    # listed: it is not gitignored, and scan_virustotal now writes
    # it only when VT_USAGE_DELTA_PATH is set, so its presence in
    # the tree is still a leak this test must catch.
    KNOWN_GENERATED = frozenset({"excluded-pairs.json", "base-apk-cache-out"})

    def test_candidate_tree_has_no_forbidden_paths(self) -> None:
        # A9-03: the candidate tree must pass the push guard — both
        # forbidden directories were removed in the R9-X delta.
        # Latent-1: this test runs against the real tree, which in
        # CI is a genuine git checkout, so .git is legitimate there
        # (allow_git=True).  The staging-tree CLI stays strict and
        # keeps rejecting .git; byproducts are caught either way.
        # The KNOWN_GENERATED tolerance is only sound while those
        # paths stay gitignored (unstageable); pin that here.
        gitignore = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8")
        self.assertIn("\nexcluded-pairs.json\n", gitignore)
        self.assertIn("\nbase-apk-cache-out/\n", gitignore)
        offenders = [
            path
            for path in check_tree(REPO_ROOT, allow_git=True)
            if path not in self.KNOWN_GENERATED
        ]
        self.assertEqual(offenders, [])


if __name__ == "__main__":
    unittest.main()
