import unittest
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"


def _load_workflow(filename: str) -> dict:
    return yaml.safe_load((WORKFLOWS / filename).read_text(encoding="utf-8"))


def _on_block(doc: dict) -> dict:
    # PyYAML (YAML 1.1) parses the bare key `on` as boolean True.
    return doc.get("on", doc.get(True, {}))


def _all_steps(doc: dict):
    for job in (doc.get("jobs") or {}).values():
        yield from job.get("steps") or []


class RepositoryOrganizationTests(unittest.TestCase):
    IMPORTANT_WORKFLOW_NAMES = {
        "build.yml": "Build and Release APKs",
        "build-all-apps.yml": "Build All Apps",
        "configuration-check.yml": "Repository Validation",
        "operations.yml": "Repository Operations",
        "scheduled-run-watch.yml": "Scheduled Run Watch",
        "dependabot-automerge.yml": "Dependabot Auto-merge and Maintenance Reminders",
        "search-site.yml": "Search Site",
    }

    # Workflows that run Python and must use the shared setup action.
    # build-all-apps.yml is deliberately absent: it only dispatches
    # build.yml via `gh` and has no Python steps at all.
    PYTHON_WORKFLOWS = ("build.yml", "configuration-check.yml", "operations.yml")

    def _workflow_name(self, filename: str) -> str:
        # RC-D E1: parsed structure, not "first line of the file" — a
        # comment or reordered key used to satisfy/break this silently.
        doc = _load_workflow(filename)
        self.assertIsInstance(doc.get("name"), str, f"workflow has no name: {filename}")
        return doc["name"]

    def test_important_workflows_have_stable_human_readable_names(self):
        self.assertEqual(
            {path.name for path in WORKFLOWS.glob("*.yml")},
            set(self.IMPORTANT_WORKFLOW_NAMES),
        )
        for filename, expected in self.IMPORTANT_WORKFLOW_NAMES.items():
            path = WORKFLOWS / filename
            self.assertTrue(path.exists(), f"required workflow missing: {filename}")
            self.assertEqual(self._workflow_name(filename), expected)

    def test_manual_full_build_has_a_separate_simple_entry_point(self):
        # RC-D E1: the dispatch command and its -f key must live in the
        # SAME step block (the old string test passed if they appeared
        # in unrelated steps), and build_all_sources must be a real
        # workflow_dispatch input of build.yml.
        doc = _load_workflow("build-all-apps.yml")
        self.assertIn("workflow_dispatch", _on_block(doc))
        dispatch_steps = [
            step
            for step in _all_steps(doc)
            if "gh workflow run build.yml" in (step.get("run") or "")
        ]
        self.assertEqual(len(dispatch_steps), 1)
        self.assertIn("-f build_all_sources=true", dispatch_steps[0]["run"])
        build_inputs = _on_block(_load_workflow("build.yml"))["workflow_dispatch"][
            "inputs"
        ]
        self.assertIn("build_all_sources", build_inputs)

    def test_push_with_buildall_keyword_dispatches_full_build(self):
        # RC-D E1: assert the trigger as parsed structure — the push
        # trigger on main plus the job-level `if` expression — not as
        # substrings that also match inside the workflow's comments.
        doc = _load_workflow("build-all-apps.yml")
        on = _on_block(doc)
        self.assertEqual(on["push"]["branches"], ["main"])
        job_if = doc["jobs"]["trigger-build-all"]["if"]
        # HQ-C-12 (LEG-06 ruling): only a subject starting with
        # the standalone "[BuildAllApps]" marker dispatches a full
        # build; mere mentions do not.
        self.assertIn(
            "startsWith(github.event.head_commit.message, '[BuildAllApps]')",
            job_if,
        )
        self.assertNotIn(
            "contains(github.event.head_commit.message, 'BuildAllApps')",
            job_if,
        )

    def test_maintenance_tasks_share_one_workflow_entry(self):
        # RC-D E1: the task list is the parsed workflow_dispatch
        # `task` choice options, not "- task" lines anywhere in text.
        doc = _load_workflow("operations.yml")
        on = _on_block(doc)
        options = on["workflow_dispatch"]["inputs"]["task"]["options"]
        # Presence of the required tasks is the contract (as in the
        # original string-based test). Exact-set equality was tried
        # first and rejected as an adjudication: a concurrent slice
        # legitimately added a "verify-download-links" task to
        # operations.yml while this remediation was in flight, and
        # additions must not break the shared-entry-point contract.
        self.assertLessEqual(
            {
                "check-upstream",
                "provider-health",
                "refresh-download-links",
                "diagnose-google-play",
                "verify-japan-egress",
                "rebuild-release-details",
                "register-google-play",
            },
            set(options),
        )
        self.assertIn("schedule", on)

        for removed in (
            "check-upstream.yml",
            "health-check.yml",
            "diagnose-google-play-purchase.yml",
            "japan-egress-check.yml",
            "publish-release-details.yml",
            "register-google-play.yml",
            "update-direct-download-links.yml",
        ):
            self.assertFalse((WORKFLOWS / removed).exists())

    def test_direct_download_catalog_is_updated_by_operations_and_build_state(self):
        text = (WORKFLOWS / "operations.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("schedule:", text)
        self.assertIn("workflow_dispatch:", text)
        self.assertIn("Morphe-AutoBuilds-Direct-Download.md", text)
        self.assertIn("Morphe-AutoBuilds-Direct-Download.ja.md", text)

        state_script = (ROOT / "scripts" / "save_successful_state.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("DIRECT_DOWNLOAD_JA_FILE", state_script)

    def test_removed_legacy_helpers_stay_removed(self):
        self.assertFalse((ROOT / "scripts" / "download_reused_apks.py").exists())
        self.assertFalse((ROOT / "scripts" / "pr_build_scope.py").exists())

    def test_readme_is_user_facing_and_setup_owns_operations(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        setup = (ROOT / "SETUP.md").read_text(encoding="utf-8")

        self.assertIn("Download APKs", readme)
        self.assertIn("SETUP.md", readme)
        self.assertIn("SETUP.ja.md", readme)
        self.assertNotIn("GPLAY_AAS_TOKEN", readme)
        self.assertNotIn("TS_OAUTH_SECRET", readme)
        self.assertNotIn("version_code` を設定ファイル", readme)

        self.assertIn("Required GitHub Secrets and Variables", setup)
        self.assertIn("Google Play download flow", setup)
        self.assertIn("APK download fallback", setup)
        self.assertIn("probe_apk_sources.py", setup)
        self.assertTrue((ROOT / "SETUP.ja.md").exists())

    def test_python_workflows_share_the_repository_setup_action(self):
        # RC-D E1: assert the shared action as an actual parsed `uses:`
        # step in each Python workflow, and that no workflow step uses
        # actions/setup-python directly (the composite action wraps
        # it; workflows must not bypass it).
        for filename in self.PYTHON_WORKFLOWS:
            doc = _load_workflow(filename)
            uses = [step.get("uses") for step in _all_steps(doc)]
            self.assertIn(
                "./.github/actions/setup-python-project",
                uses,
                f"{filename} has no shared setup-python-project step",
            )
        for path in WORKFLOWS.glob("*.yml"):
            doc = _load_workflow(path.name)
            for step in _all_steps(doc):
                uses = step.get("uses") or ""
                self.assertFalse(
                    uses.startswith("actions/setup-python@"),
                    f"{path.name} should use the shared Python setup action",
                )

        action = yaml.safe_load(
            (ROOT / ".github" / "actions" / "setup-python-project" / "action.yml").read_text(
                encoding="utf-8"
            )
        )
        self.assertIn("install-dependencies", action["inputs"])
        install_steps = [
            step
            for step in action["runs"]["steps"]
            if "inputs.install-dependencies == 'true'" in (step.get("if") or "")
        ]
        self.assertTrue(install_steps, "no dependency-install step is gated on the input")
        setup_steps = [
            step
            for step in action["runs"]["steps"]
            if (step.get("uses") or "").startswith("actions/setup-python@")
        ]
        self.assertEqual(len(setup_steps), 1)
        # PDCA P-81: the version is an input defaulting to 3.11 so
        # the fast-gate job can run the subset on 3.12 through the
        # same shared action.
        self.assertEqual(
            setup_steps[0]["with"]["python-version"],
            "${{ inputs.python-version }}",
        )
        self.assertEqual(
            action["inputs"]["python-version"]["default"], "3.11"
        )

    def test_issue_forms_support_bilingual_reports_and_safe_attachments(self):
        issue_templates = ROOT / ".github" / "ISSUE_TEMPLATE"
        forms = [
            issue_templates / "01_build_download.yml",
            issue_templates / "02_app_runtime.yml",
            issue_templates / "03_actions_release.yml",
            issue_templates / "04_other_problem.yml",
            issue_templates / "feature_request.yml",
        ]
        for path in forms:
            text = path.read_text(encoding="utf-8")
            self.assertIn("English and Japanese", text, path.name)
            self.assertIn("Do not attach APK files", text, path.name)
            self.assertIn("アクセストークン", text, path.name)

        config = (issue_templates / "config.yml").read_text(encoding="utf-8")
        self.assertIn("CONTRIBUTING.md", config)

    def test_contributor_guides_are_bilingual_and_document_required_checks(self):
        english = (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
        japanese = (ROOT / "CONTRIBUTING.ja.md").read_text(encoding="utf-8")
        for text in (english, japanese):
            self.assertIn("unittest discover tests", text)
            self.assertIn("actionlint", text)
        self.assertIn("CONTRIBUTING.ja.md", english)
        self.assertIn("CONTRIBUTING.md", japanese)


if __name__ == "__main__":
    unittest.main()
