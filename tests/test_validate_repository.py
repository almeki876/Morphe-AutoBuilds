import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import validate_repository


class WorkflowReferenceValidationTests(unittest.TestCase):
    def _validate(self, workflow_text: str) -> validate_repository.Validation:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            workflows = root / ".github" / "workflows"
            workflows.mkdir(parents=True)
            (workflows / "check.yml").write_text(workflow_text, encoding="utf-8")
            result = validate_repository.Validation()
            with mock.patch.object(validate_repository, "ROOT", root):
                validate_repository._validate_workflows(result)
            return result

    def test_missing_python_script_is_rejected(self) -> None:
        result = self._validate("run: python3 scripts/missing.py\n")
        self.assertEqual(len(result.errors), 1)
        error = result.errors[0].replace("\\", "/")
        self.assertIn(".github/workflows/check.yml", error)
        self.assertIn("missing referenced script scripts/missing.py", error)

    def test_missing_dispatched_workflow_is_rejected(self) -> None:
        result = self._validate("run: gh workflow run missing.yml\n")
        self.assertEqual(len(result.errors), 1)
        error = result.errors[0].replace("\\", "/")
        self.assertIn(".github/workflows/check.yml", error)
        self.assertIn("missing dispatched workflow missing.yml", error)

    def test_existing_script_and_workflow_are_accepted(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            workflows = root / ".github" / "workflows"
            scripts = root / "scripts"
            workflows.mkdir(parents=True)
            scripts.mkdir()
            (scripts / "task.py").write_text("", encoding="utf-8")
            (workflows / "build.yml").write_text("name: build\n", encoding="utf-8")
            (workflows / "check.yml").write_text(
                "run: |\n"
                "  python3 -m scripts.task\n"
                "  gh workflow run build.yml\n",
                encoding="utf-8",
            )
            result = validate_repository.Validation()
            with mock.patch.object(validate_repository, "ROOT", root):
                validate_repository._validate_workflows(result)
            self.assertEqual(result.errors, [])


class PatchConfigValidationTests(unittest.TestCase):
    def _validate(self, entry: dict) -> validate_repository.Validation:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sources = root / "sources"
            sources.mkdir()
            (sources / "slick.json").write_text("{}", encoding="utf-8")
            (root / "my-patch-config.json").write_text(
                json.dumps({"patch_list": [entry]}), encoding="utf-8"
            )
            result = validate_repository.Validation()
            with mock.patch.object(validate_repository, "ROOT", root):
                validate_repository._validate_patch_config(
                    {"slack": {"com.Slack"}}, result
                )
            return result

    def test_required_outside_force_enable_is_rejected(self) -> None:
        result = self._validate(
            {
                "app_name": "slack",
                "source": "slick",
                "force_enable": ["Cache cleaner"],
                "required": ["Slick Android"],
            }
        )
        self.assertTrue(
            any(
                "required patches are not in force_enable" in error
                and "Slick Android" in error
                for error in result.errors
            ),
            result.errors,
        )

    def test_aggregate_patch_alone_is_accepted(self) -> None:
        result = self._validate(
            {
                "app_name": "slack",
                "source": "slick",
                "force_enable": ["Slick Android"],
                "required": ["Slick Android"],
            }
        )
        self.assertEqual(result.errors, [])

    def test_aggregate_plus_constituents_is_rejected(self) -> None:
        # Slack/slick v1.5.0 selection guard rejects the aggregate
        # "Slick Android" enabled together with its constituent
        # patches; every selected patch then fails (2026-12-26).
        result = self._validate(
            {
                "app_name": "slack",
                "source": "slick",
                "force_enable": ["Cache cleaner", "Slick Android"],
                "required": ["Slick Android"],
            }
        )
        self.assertEqual(len(result.errors), 1)
        self.assertIn("must be exactly ['Slick Android']", result.errors[0])


class _TempRootTestCase(unittest.TestCase):
    def _root(self, directory: str) -> Path:
        return Path(directory)

    def _run(self, root: Path, function, *args) -> validate_repository.Validation:
        result = validate_repository.Validation()
        with mock.patch.object(validate_repository, "ROOT", root):
            function(*args, result)
        return result

    @staticmethod
    def _write(root: Path, relative: str, data) -> None:
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(data, str):
            path.write_text(data, encoding="utf-8")
        else:
            path.write_text(json.dumps(data), encoding="utf-8")


class UnknownKeyValidationTests(_TempRootTestCase):
    def test_provider_config_unknown_key_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = self._root(directory)
            self._write(
                root,
                "apps/apkpure/example.json",
                {
                    "name": "example",
                    "package": "com.example.app",
                    "google_play_fallback": True,
                },
            )
            result = self._run(
                root, validate_repository._validate_provider_configs
            )
        self.assertEqual(len(result.errors), 1)
        self.assertIn("unknown key(s): google_play_fallback", result.errors[0])

    def test_metadata_unknown_key_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = self._root(directory)
            self._write(
                root,
                "app-metadata/example.json",
                {"package": "com.example.app", "source_poilcy": "provider-chain"},
            )
            result = self._run(root, validate_repository._validate_app_metadata)
        self.assertEqual(len(result.errors), 1)
        self.assertIn("unknown key(s): source_poilcy", result.errors[0])

    def test_patch_entry_unknown_key_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = self._root(directory)
            self._write(root, "sources/slick.json", [{"name": "slick"}])
            self._write(
                root,
                "my-patch-config.json",
                {
                    "patch_list": [
                        {"app_name": "slack", "source": "slick", "force_enable": ["Slick Android"], "disbale": []}
                    ]
                },
            )
            result = self._run(
                root,
                validate_repository._validate_patch_config,
                {"slack": {"com.Slack"}},
            )
        self.assertEqual(len(result.errors), 1)
        self.assertIn("unknown key(s): disbale", result.errors[0])

    def test_arch_entry_unknown_key_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = self._root(directory)
            self._write(
                root,
                "arch-config.json",
                [
                    {
                        "app_name": "slack",
                        "source": "slick",
                        "arches": ["universal"],
                        "archs": ["universal"],
                    }
                ],
            )
            result = self._run(
                root,
                validate_repository._validate_arch_config,
                {("slack", "slick")},
            )
        self.assertEqual(len(result.errors), 1)
        self.assertIn("unknown key(s): archs", result.errors[0])

    def test_source_item_unknown_key_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = self._root(directory)
            self._write(
                root,
                "sources/example.json",
                [
                    {"name": "example"},
                    {
                        "user": "octo",
                        "repo": "patches",
                        "tag": "latest",
                        "branch": "main",
                    },
                ],
            )
            result = self._run(root, validate_repository._validate_sources)
        self.assertEqual(len(result.errors), 1)
        self.assertIn("unknown key(s): branch", result.errors[0])


class ProviderConfigValueTests(_TempRootTestCase):
    def _validate_config(self, config: dict) -> validate_repository.Validation:
        with tempfile.TemporaryDirectory() as directory:
            root = self._root(directory)
            self._write(root, "apps/apkmirror/example.json", config)
            return self._run(root, validate_repository._validate_provider_configs)

    def test_numeric_version_is_rejected(self) -> None:
        result = self._validate_config(
            {"name": "example", "package": "com.example.app", "version": 351}
        )
        self.assertEqual(len(result.errors), 1)
        self.assertIn("version must be a string", result.errors[0])

    def test_string_primary_is_rejected(self) -> None:
        result = self._validate_config(
            {"name": "example", "package": "com.example.app", "primary": "true"}
        )
        self.assertEqual(len(result.errors), 1)
        self.assertIn("primary must be a boolean", result.errors[0])

    def test_unknown_arch_is_rejected(self) -> None:
        result = self._validate_config(
            {"name": "example", "package": "com.example.app", "arch": "arm64_v8a"}
        )
        self.assertEqual(len(result.errors), 1)
        self.assertIn("unsupported arch", result.errors[0])

    def test_compound_arch_is_accepted(self) -> None:
        result = self._validate_config(
            {
                "name": "example",
                "package": "com.example.app",
                "arch": "arm64-v8a + armeabi-v7a",
            }
        )
        self.assertEqual(result.errors, [])

    def test_version_code_without_version_pin_is_rejected(self) -> None:
        result = self._validate_config(
            {
                "name": "example",
                "package": "com.example.app",
                "version_code": 351011,
            }
        )
        self.assertEqual(len(result.errors), 1)
        self.assertIn(
            "version_code must accompany an exact version pin",
            result.errors[0],
        )

    def test_version_code_with_empty_version_is_rejected(self) -> None:
        result = self._validate_config(
            {
                "name": "example",
                "package": "com.example.app",
                "version": "",
                "version_code": 351011,
            }
        )
        self.assertEqual(len(result.errors), 1)
        self.assertIn(
            "version_code must accompany an exact version pin",
            result.errors[0],
        )

    def test_version_code_with_version_pin_is_accepted(self) -> None:
        result = self._validate_config(
            {
                "name": "example",
                "package": "com.example.app",
                "version": "351.11",
                "version_code": 351011,
            }
        )
        self.assertEqual(result.errors, [])


class AppMetadataValueTests(_TempRootTestCase):
    def _validate_metadata(self, metadata: dict, extra_files=()):
        with tempfile.TemporaryDirectory() as directory:
            root = self._root(directory)
            self._write(root, "app-metadata/example.json", metadata)
            for relative in extra_files:
                self._write(root, relative, {})
            return self._run(root, validate_repository._validate_app_metadata)

    def test_typoed_egress_policy_is_rejected(self) -> None:
        result = self._validate_metadata(
            {"package": "com.example.app", "egress_policy": "japan_frist"}
        )
        self.assertEqual(len(result.errors), 1)
        self.assertIn("egress_policy must be one of", result.errors[0])

    def test_japan_first_egress_policy_is_accepted(self) -> None:
        result = self._validate_metadata(
            {"package": "com.example.app", "egress_policy": "japan-first"}
        )
        self.assertEqual(result.errors, [])

    def test_signing_cert_sha256_pin_is_accepted(self) -> None:
        # AO-CFG-01: the cert pin consumed by
        # src.providers.signing_cert_sha256() must pass validation.
        result = self._validate_metadata(
            {
                "package": "com.example.app",
                "signing_cert_sha256": (
                    "0123456789abcdef0123456789abcdef"
                    "0123456789abcdef0123456789abcdef"
                ),
            }
        )
        self.assertEqual(result.errors, [])

    def test_require_japanese_is_accepted(self) -> None:
        # AO-SRC-03 handoff: the Japanese-resources policy consumed by
        # src.providers.require_japanese() must pass validation.
        result = self._validate_metadata(
            {"package": "com.example.app", "require_japanese": False}
        )
        self.assertEqual(result.errors, [])

    def test_excluded_provider_with_live_config_is_rejected(self) -> None:
        result = self._validate_metadata(
            {"package": "com.example.app", "excluded_providers": ["apkpure"]},
            extra_files=("apps/apkpure/example.json",),
        )
        self.assertEqual(len(result.errors), 1)
        self.assertIn("is excluded but", result.errors[0])

    def test_excluded_provider_without_config_is_accepted(self) -> None:
        result = self._validate_metadata(
            {"package": "com.example.app", "excluded_providers": ["apkpure"]}
        )
        self.assertEqual(result.errors, [])


class DeadSourceWarningTests(_TempRootTestCase):
    def test_dead_source_entry_warns_but_is_kept(self) -> None:
        # hoo-dles was the production dead source until its successor
        # hoodles was registered on Codeberg (2026-12-24); the warning
        # mechanism itself is exercised with an injected entry.
        with tempfile.TemporaryDirectory() as directory:
            root = self._root(directory)
            self._write(root, "sources/hoo-dles.json", [{"name": "hoo-dles"}])
            self._write(
                root,
                "my-patch-config.json",
                {"patch_list": [{"app_name": "duolingo", "source": "hoo-dles"}]},
            )
            with mock.patch.dict(
                validate_repository.DEAD_SOURCES,
                {"hoo-dles": "upstream repository is disabled"},
            ):
                result = self._run(
                    root,
                    validate_repository._validate_patch_config,
                    {"duolingo": {"com.duolingo"}},
                )
        self.assertEqual(result.errors, [])
        self.assertEqual(len(result.warnings), 1)
        self.assertIn("dead source hoo-dles", result.warnings[0])


class DocsValidationTests(_TempRootTestCase):
    def test_retired_repo_link_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = self._root(directory)
            self._write(
                root,
                "README.ja.md",
                "see https://github.com/OkiAir914/Morphe-AutoBuilds/releases",
            )
            result = self._run(root, validate_repository._validate_docs)
        self.assertEqual(len(result.errors), 1)
        self.assertIn("retired repository", result.errors[0])

    def test_current_repo_link_is_accepted(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = self._root(directory)
            self._write(
                root,
                "README.md",
                "see https://github.com/almeki876/Morphe-AutoBuilds/releases",
            )
            result = self._run(root, validate_repository._validate_docs)
        self.assertEqual(result.errors, [])

    def test_retired_repo_in_obtainium_import_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = self._root(directory)
            self._write(
                root,
                "obtainium-apps.json",
                {"apps": [{"url": "https://github.com/OkiAir914/Morphe-AutoBuilds"}]},
            )
            result = self._run(root, validate_repository._validate_docs)
        self.assertEqual(len(result.errors), 1)
        self.assertIn("retired repository", result.errors[0])
        self.assertIn("obtainium-apps.json", result.errors[0])

    def test_retired_repo_in_obtainium_subset_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = self._root(directory)
            self._write(
                root,
                "obtainium/obtainium-apps-example.json",
                {"apps": [{"author": "OkiAir914/Morphe-AutoBuilds"}]},
            )
            result = self._run(root, validate_repository._validate_docs)
        self.assertEqual(len(result.errors), 1)
        self.assertIn("retired repository", result.errors[0])


class OutputIdentityGateTests(unittest.TestCase):
    """Rename/version-code patch selection requires a declaration
    (2026-12-26, 46-leg target build 51941383899)."""

    def _validate(self, entry: dict) -> validate_repository.Validation:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sources = root / "sources"
            sources.mkdir()
            (sources / "other.json").write_text("{}", encoding="utf-8")
            (root / "my-patch-config.json").write_text(
                json.dumps({"patch_list": [entry]}), encoding="utf-8"
            )
            result = validate_repository.Validation()
            with mock.patch.object(validate_repository, "ROOT", root):
                validate_repository._validate_patch_config(
                    {"slack": {"com.Slack"}}, result
                )
            return result

    def test_rename_patch_without_declaration_is_rejected(self) -> None:
        result = self._validate(
            {
                "app_name": "slack",
                "source": "other",
                "options": [
                    {"patch": "Package Rename", "key": "app_display_name", "value": "X"}
                ],
            }
        )
        self.assertTrue(
            any("output_package" in e for e in result.errors), result.errors
        )

    def test_version_code_patch_without_declaration_is_rejected(self) -> None:
        result = self._validate(
            {
                "app_name": "slack",
                "source": "other",
                "required": ["Change version code"],
            }
        )
        self.assertTrue(
            any("output_version_code" in e for e in result.errors),
            result.errors,
        )

    def test_declaration_with_note_is_accepted(self) -> None:
        result = self._validate(
            {
                "app_name": "slack",
                "source": "other",
                "options": [
                    {"patch": "Package Rename", "key": "app_display_name", "value": "X"}
                ],
                "output_package": "com.Slack.morphe",
                "output_identity_note": "bundle default rename",
            }
        )
        self.assertEqual(result.errors, [])

    def test_declaration_without_note_is_rejected(self) -> None:
        result = self._validate(
            {
                "app_name": "slack",
                "source": "other",
                "output_package": "com.Slack.morphe",
            }
        )
        self.assertTrue(
            any("output_identity_note" in e for e in result.errors),
            result.errors,
        )

    def test_malformed_declaration_is_rejected(self) -> None:
        result = self._validate(
            {
                "app_name": "slack",
                "source": "other",
                "output_package": "not a package",
                "output_version_code": -1,
                "output_identity_note": "x",
            }
        )
        self.assertEqual(len(result.errors), 2, result.errors)


class LegAdmissionGateTests(unittest.TestCase):
    """Skipped/disabled legs must record why and when to re-check
    (2026-12-26: paid/oversize legs failed every run with no
    machine-readable reason)."""

    def _validate(self, entry: dict) -> validate_repository.Validation:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sources = root / "sources"
            sources.mkdir()
            (sources / "other.json").write_text("{}", encoding="utf-8")
            (root / "my-patch-config.json").write_text(
                json.dumps({"patch_list": [entry]}), encoding="utf-8"
            )
            result = validate_repository.Validation()
            with mock.patch.object(validate_repository, "ROOT", root):
                validate_repository._validate_patch_config(
                    {"slack": {"com.Slack"}}, result
                )
            return result

    def test_skip_without_reason_is_rejected(self) -> None:
        result = self._validate(
            {"app_name": "slack", "source": "other", "skip_build": True}
        )
        self.assertTrue(any("skip_reason" in e for e in result.errors), result.errors)
        self.assertTrue(any("review_after" in e for e in result.errors), result.errors)

    def test_skip_with_reason_and_review_date_is_accepted(self) -> None:
        result = self._validate(
            {
                "app_name": "slack",
                "source": "other",
                "skip_build": True,
                "skip_reason": "paid app, no legitimate APK route",
                "review_after": "2027-01-26",
            }
        )
        self.assertEqual(result.errors, [])

    def test_reason_on_building_leg_is_rejected(self) -> None:
        result = self._validate(
            {
                "app_name": "slack",
                "source": "other",
                "skip_reason": "stale",
                "review_after": "2027-01-26",
            }
        )
        self.assertTrue(
            any("require skip_build" in e for e in result.errors), result.errors
        )

    def test_malformed_review_date_is_rejected(self) -> None:
        result = self._validate(
            {
                "app_name": "slack",
                "source": "other",
                "skip_build": True,
                "skip_reason": "paid",
                "review_after": "next month",
            }
        )
        self.assertTrue(any("review_after" in e for e in result.errors), result.errors)


class ObtainiumMigrationValidationTests(unittest.TestCase):
    def _validate(self, replacements: list) -> validate_repository.Validation:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "my-patch-config.json").write_text(
                json.dumps({"patch_list": [{"app_name": "github", "source": "amfakh"}]}),
                encoding="utf-8",
            )
            (root / "obtainium-migrations.json").write_text(
                json.dumps(
                    {
                        "schemaVersion": 1,
                        "migrations": [
                            {
                                "app": "github",
                                "oldSource": "hoo-dles",
                                "oldFilter": r"^github-.*-hoo\-dles-.*\.apk$",
                                "replacements": replacements,
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            result = validate_repository.Validation()
            with mock.patch.object(validate_repository, "ROOT", root):
                validate_repository._validate_obtainium_migrations(result)
            return result

    def test_valid_replacement_is_accepted(self) -> None:
        result = self._validate(
            [{"source": "amfakh", "name": "GitHub", "filter": r"^github-.*-amfakh-.*\.apk$"}]
        )
        self.assertEqual(result.errors, [])

    def test_replacement_value_types_are_rejected(self) -> None:
        # Judicial re-audit 2026-12-29: this exact record used to pass.
        result = self._validate([{"source": 123, "name": None, "filter": ""}])
        self.assertTrue(
            any("obtainium-migrations.json is invalid" in e for e in result.errors),
            result.errors,
        )

    def test_non_object_replacement_is_rejected(self) -> None:
        result = self._validate(["amfakh"])
        self.assertTrue(
            any("obtainium-migrations.json is invalid" in e for e in result.errors),
            result.errors,
        )


if __name__ == "__main__":
    unittest.main()
