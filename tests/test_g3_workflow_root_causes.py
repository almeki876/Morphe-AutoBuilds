"""Remediation G3: workflow-side root-cause fixes, asserted semantically.

Each test class maps to one register item (RC-A / RC-B / RC-C / RC-E /
RC-F handoff).  The workflows are parsed as YAML and the assertions run
against the parsed structure (job dicts, step env, `if` expressions), so
a formatting-only edit cannot silently satisfy or break them.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

import yaml

WORKFLOWS = Path(".github/workflows")


def _load(name: str) -> dict:
    return yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))


def _on_block(doc: dict) -> dict:
    # PyYAML (YAML 1.1) parses the bare key `on` as boolean True.
    return doc.get("on", doc.get(True, {}))


def _step(job: dict, *, name: str | None = None, step_id: str | None = None) -> dict:
    for step in job.get("steps", []):
        if name is not None and step.get("name") == name:
            return step
        if step_id is not None and step.get("id") == step_id:
            return step
    raise AssertionError(f"step name={name!r} id={step_id!r} not found")


def _dispatch_input_keys(text: str) -> list[set[str]]:
    """Input keys of every `gh workflow run build.yml` call in a file.

    The dispatch commands use backslash line continuations inside the
    run blocks; follow them so all `-f key=value` pairs are collected.
    """
    dispatches: list[set[str]] = []
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if "gh workflow run build.yml" not in line:
            continue
        command = [line]
        while command[-1].rstrip().endswith("\\") and index + len(command) < len(lines):
            command.append(lines[index + len(command)])
        joined = "\n".join(command)
        dispatches.append(set(re.findall(r"-f\s+([A-Za-z_][A-Za-z0-9_]*)=", joined)))
    return dispatches


class DispatchContractTests(unittest.TestCase):
    """RC-D item 2: the dispatch `-f` keys must match build.yml inputs.

    A renamed/removed input used to leave every test green while the
    daily dispatch failed at runtime and updates silently never built.
    """

    @classmethod
    def setUpClass(cls) -> None:
        build = _load("build.yml")
        cls.build_inputs = set(_on_block(build)["workflow_dispatch"]["inputs"])

    def test_operations_dispatch_keys_exist(self) -> None:
        text = (WORKFLOWS / "operations.yml").read_text(encoding="utf-8")
        dispatches = _dispatch_input_keys(text)
        self.assertTrue(dispatches, "no build.yml dispatch found in operations.yml")
        for keys in dispatches:
            self.assertLessEqual(keys, self.build_inputs)

    def test_build_all_apps_dispatch_keys_exist(self) -> None:
        text = (WORKFLOWS / "build-all-apps.yml").read_text(encoding="utf-8")
        dispatches = _dispatch_input_keys(text)
        self.assertTrue(dispatches, "no build.yml dispatch found in build-all-apps.yml")
        for keys in dispatches:
            self.assertLessEqual(keys, self.build_inputs)


class OperationsWiringTests(unittest.TestCase):
    """RC-B B-01 (resolved tags) and B-02 (dead PAT env)."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.operations = _load("operations.yml")
        cls.check_upstream = cls.operations["jobs"]["check-upstream"]

    def test_download_stage_consumes_resolved_tags(self) -> None:
        for step_id in ("dl-cli", "pinned"):
            step = _step(self.check_upstream, step_id=step_id)
            self.assertEqual(
                step["env"]["SOURCE_TAGS_JSON"],
                "${{ steps.tool-cache-key.outputs.resolved_tags }}",
                step_id,
            )

    def test_no_step_sets_dead_pat_env(self) -> None:
        for job_name, job in self.operations["jobs"].items():
            for step in job.get("steps", []):
                env = step.get("env") or {}
                self.assertNotIn(
                    "PAT",
                    env,
                    f"{job_name}/{step.get('name')} still sets the unconsumed PAT env",
                )


class VirusTotalCacheKeyTests(unittest.TestCase):
    """A2-F01: the VT hash-cache key must be unique per matrix leg."""

    @classmethod
    def setUpClass(cls) -> None:
        build = _load("build.yml")
        # AC-01: the base scan (and its hash cache) moved to the
        # download-apps legs.
        cls.build_apps = build["jobs"]["download-apps"]

    def test_restore_key_includes_source(self) -> None:
        step = _step(self.build_apps, step_id="vt-cache-restore")
        self.assertIn("matrix.source", step["with"]["key"])
        self.assertIn("matrix.source", step["with"]["restore-keys"])

    def test_save_key_includes_source(self) -> None:
        step = _step(self.build_apps, name="Save VirusTotal Hash Cache")
        self.assertIn("matrix.source", step["with"]["key"])
        self.assertIn("matrix.app_name", step["with"]["key"])


class IssueLabelGuardTests(unittest.TestCase):
    """A2-F03: `--label "bug"` must not be able to kill the report."""

    def _assert_guarded(self, run_text: str) -> None:
        self.assertIn("gh label create bug", run_text)
        creates = [
            line
            for line in run_text.splitlines()
            if "gh issue create" in line
        ]
        self.assertGreaterEqual(len(creates), 2, run_text)
        self.assertIn('--label "bug"', creates[0])
        self.assertNotIn("--label", creates[-1])

    def test_build_failure_issue_is_guarded(self) -> None:
        build = _load("build.yml")
        step = _step(
            build["jobs"]["handle-build-failure"],
            name="Open or Update Failure Issue",
        )
        self._assert_guarded(step["run"])

    def test_upstream_check_failure_issue_is_guarded(self) -> None:
        operations = _load("operations.yml")
        step = _step(
            operations["jobs"]["check-upstream"],
            name="Open or Update Upstream Check Failure Issue",
        )
        self._assert_guarded(step["run"])


class BuildAppsGateTests(unittest.TestCase):
    """RC-C G-A1: the build phase must not fail open at job level."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.build = _load("build.yml")

    def test_build_apps_result_is_not_masked(self) -> None:
        job = self.build["jobs"]["build-apps"]
        self.assertNotEqual(job.get("continue-on-error"), True)
        # All legs still run to completion when one leg fails.
        self.assertEqual(job["strategy"]["fail-fast"], False)

    def test_partial_reporter_survives_a_failed_leg(self) -> None:
        job = self.build["jobs"]["report-partial-patch-failures"]
        self.assertIn("!cancelled()", job["if"])


class MainBranchPushSerializationTests(unittest.TestCase):
    """E-ISS-14: every git push to main shares one concurrency group."""

    def _assert_group(self, job: dict) -> None:
        concurrency = job["concurrency"]
        self.assertEqual(concurrency["group"], "main-branch-push")
        self.assertEqual(concurrency["cancel-in-progress"], False)
        self.assertEqual(concurrency["queue"], "max")

    def test_push_jobs_share_one_group(self) -> None:
        build = _load("build.yml")
        self._assert_group(build["jobs"]["persist-successful-state"])
        operations = _load("operations.yml")
        self._assert_group(operations["jobs"]["refresh-download-links"])
        self._assert_group(operations["jobs"]["rebuild-release-details"])
        self._assert_group(operations["jobs"]["update-tool-manifest"])


class FinalVtScanTests(unittest.TestCase):
    """RC-F: the final (patched) APK scan job and its fail-closed gate."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.build = _load("build.yml")
        cls.job = cls.build["jobs"]["scan-final-apks"]

    def test_opt_out_input_exists_and_defaults_on(self) -> None:
        inputs = _on_block(self.build)["workflow_dispatch"]["inputs"]
        self.assertIn("final_vt_scan", inputs)
        self.assertEqual(str(inputs["final_vt_scan"]["default"]), "true")

    def test_job_scans_the_final_apks(self) -> None:
        runs = "\n".join(
            step.get("run", "") for step in self.job["steps"]
        )
        self.assertIn("scripts.scan_virustotal", runs)
        self.assertIn("--directory all-apks", runs)
        self.assertIn("virustotal_final_results.json", runs)
        self.assertIn("draft_release collect", runs)
        # Fail-closed key check: a dedicated step that exits non-zero
        # when the secret is absent.
        require = _step(self.job, name="Require VirusTotal API Key")
        self.assertIn("VIRUSTOTAL_API_KEY", require["run"])
        self.assertIn("exit 1", require["run"])
        # The job itself is gated on the opt-out input.
        self.assertIn("final_vt_scan", self.job["if"])

    def test_create_release_not_skipped_by_scan_failure(self) -> None:
        create_release = self.build["jobs"]["create-release"]
        self.assertIn("scan-final-apks", create_release["needs"])
        # Fundamental rule: scan infra failure must not skip CIR;
        # per-pair gates withhold unscanned legs inside.
        self.assertIn(
            "needs.scan-final-apks.result != 'cancelled'",
            create_release["if"],
        )


class M3bFinalScanGateWiringTests(unittest.TestCase):
    """M3b / AO2-X-02 + AO2-WF-02: the final per-pair gate is inert
    in production unless the workflow wiring lets it run, and a
    scan-only failure must file an issue."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.build = _load("build.yml")
        cls.scan = cls.build["jobs"]["scan-final-apks"]
        cls.reporter = cls.build["jobs"]["report-build-failures"]

    def test_final_scan_does_not_fail_on_unsafe(self) -> None:
        # Without --no-fail-on-unsafe the scan job exits 1 on any
        # unsafe final APK and the per-pair gate in create-release
        # is unreachable.
        step = _step(self.scan, name="Scan Final APKs with VirusTotal")
        self.assertIn("--no-fail-on-unsafe", step["run"])
        self.assertIn("virustotal_final_results.json", step["run"])

    def test_base_scan_still_fails_on_unsafe(self) -> None:
        # The flag belongs ONLY on the final scan: the base scan must
        # keep failing the run on an unsafe base APK (default True).
        build_apps = self.build["jobs"]["download-apps"]
        step = _step(
            build_apps, name="Start Concurrent VirusTotal Base APK Scan"
        )
        self.assertIn("scripts.scan_virustotal", step["run"])
        self.assertNotIn("--no-fail-on-unsafe", step["run"])
        self.assertNotIn("--fail-on-unsafe", step["run"])

    def test_reporter_waits_for_the_final_scan(self) -> None:
        self.assertIn("scan-final-apks", self.reporter["needs"])

    def test_scan_only_failure_step(self) -> None:
        step = _step(self.reporter, name="Report Scan-Only Failure")
        self.assertIn("always()", step["if"])
        self.assertIn(
            "needs.scan-final-apks.result == 'failure'", step["if"]
        )
        self.assertIn(
            'python3 scripts/report_build_failure.py --scan-result',
            step["run"],
        )
        self.assertIn(
            'needs.scan-final-apks.result', step["run"]
        )
        env = step["env"]
        self.assertEqual(env["GH_TOKEN"], "${{ secrets.GITHUB_TOKEN }}")
        self.assertEqual(env["GH_REPO"], "${{ github.repository }}")
        self.assertIn("github.run_id", env["RUN_URL"])
        self.assertEqual(
            env["FINAL_VT_RESULT"], "${{ needs.scan-final-apks.result }}"
        )

    def test_handle_build_failure_scan_clause_stays(self) -> None:
        # The fallback reporter's scan-only clause (second branch)
        # stays live alongside the script-mode step: both dedup on
        # the same exact issue title, so no duplicate issues, and
        # removing either path must be a deliberate decision, not
        # an accidental edit. The clause appears twice in the
        # expression — once inside the first branch, once standalone.
        clause = "needs.scan-final-apks.result == 'failure'"
        expression = _load("build.yml")["jobs"]["handle-build-failure"]["if"]
        self.assertEqual(expression.count(clause), 2)


class CloseTokenContractTests(unittest.TestCase):
    """E-ISS-1 (workflow side): the issue closer's bot-author gate only
    holds while the reporting/closing jobs run as github-actions[bot],
    i.e. with the default GITHUB_TOKEN — never a custom PAT."""

    def test_close_jobs_use_the_default_token(self) -> None:
        build = _load("build.yml")
        for job_name in ("close-resolved-issues", "report-build-failures"):
            job = build["jobs"][job_name]
            tokens = [
                step["env"]["GH_TOKEN"]
                for step in job["steps"]
                if "GH_TOKEN" in (step.get("env") or {})
            ]
            self.assertTrue(tokens, job_name)
            for token in tokens:
                self.assertEqual(token, "${{ secrets.GITHUB_TOKEN }}", job_name)


class ToolVersionsRecordTests(unittest.TestCase):
    """RC-F handoff: tool_versions is recorded, not just key material."""

    def test_build_workflow_exposes_tool_versions(self) -> None:
        build = _load("build.yml")
        outputs = build["jobs"]["download-tools"]["outputs"]
        self.assertEqual(
            outputs["tool_versions"],
            "${{ steps.resolve-tags.outputs.tool_versions }}",
        )
        _step(
            build["jobs"]["download-tools"],
            name="Record Resolved Tool Versions",
        )

    def test_operations_records_tool_versions(self) -> None:
        operations = _load("operations.yml")
        _step(
            operations["jobs"]["check-upstream"],
            name="Record Resolved Tool Versions",
        )


class ToolManifestAutoTrackTests(unittest.TestCase):
    """Owner decision 2026-12-09: pins auto-track upstream, but only a
    two-route-verified digest may move a pin.  The workflow side must
    commit a verified bump and must surface — never apply — an
    unverifiable one."""

    @classmethod
    def setUpClass(cls) -> None:
        operations = _load("operations.yml")
        cls.job = operations["jobs"]["update-tool-manifest"]

    def test_runs_with_the_daily_upstream_check(self) -> None:
        self.assertIn("check-upstream", self.job["if"])
        self.assertIn("schedule", self.job["if"])

    def test_update_step_invokes_the_script_defensively(self) -> None:
        step = _step(self.job, step_id="tool-manifest-update")
        self.assertEqual(step["continue-on-error"], True)
        self.assertIn("scripts/update_tool_manifest.py", step["run"])
        # Safe to land before the script exists.
        self.assertIn("not present yet", step["run"])

    def test_commit_only_on_verified_success_via_robust_push(self) -> None:
        step = _step(self.job, step_id="tool-manifest-commit")
        self.assertIn("outcome == 'success'", step["if"])
        # G3b exit-code alignment: success alone is not enough — the
        # script's "bumped" code (3) is what authorizes the commit;
        # exit 0 (already current) must not reach this step.
        self.assertIn("outputs.exit_code == '3'", step["if"])
        self.assertIn("tools-manifest.json", step["run"])
        self.assertIn("git pull --rebase origin main", step["run"])
        self.assertIn("git push", step["run"])

    def test_check_step_captures_the_script_exit_code(self) -> None:
        # G3b: the script distinguishes current (0) from bumped (3)
        # from failed (1) purely by exit code, so the step must
        # capture PIPESTATUS[0] (the pipe to tee would otherwise mask
        # it) and republish it as an output, treating 3 as success.
        step = _step(self.job, step_id="tool-manifest-update")
        self.assertIn("PIPESTATUS[0]", step["run"])
        self.assertIn('echo "exit_code=$code"', step["run"])
        self.assertIn('"$code" -eq 3', step["run"])

    def test_workflow_bump_code_matches_the_script_contract(self) -> None:
        # Pin both sides of the contract: if the script's codes ever
        # change, this test forces the workflow to change with them.
        script = Path("scripts/update_tool_manifest.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("EXIT_CURRENT = 0", script)
        self.assertIn("EXIT_BUMPED = 3", script)
        self.assertIn("EXIT_FAILED = 1", script)
        commit = _step(self.job, step_id="tool-manifest-commit")
        self.assertIn("exit_code == '3'", commit["if"])
        # The issue step keys on the step outcome, which the check
        # step only reports as failure for codes other than 0/3 —
        # a verified bump (3) can never open the failure issue.
        issue = _step(
            self.job,
            name="Open or Update Tool Manifest Verification Issue",
        )
        self.assertIn("outcome == 'failure'", issue["if"])
        self.assertNotIn("exit_code == '3'", issue["if"])

    def test_unverified_update_opens_an_issue_instead(self) -> None:
        step = _step(
            self.job,
            name="Open or Update Tool Manifest Verification Issue",
        )
        self.assertIn("outcome == 'failure'", step["if"])
        self.assertIn("gh issue create", step["run"])


class BundleCacheScopeEnvTests(unittest.TestCase):
    """AO2-WF-01 (workflow leg): the completeness gate's scope env must
    reach the script exactly as dispatched.  `apk_updated_apps` is a
    JSON-array string (default '[]'); the workflow must pass it through
    verbatim — reshaping it here would silently change the parser's
    contract, and the parser (scripts side) is the place that accepts
    both the JSON-array and comma-list shapes."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.build = _load("build.yml")

    def test_apk_updated_apps_input_is_a_json_array(self) -> None:
        inputs = _on_block(self.build)["workflow_dispatch"]["inputs"]
        apk_input = inputs["apk_updated_apps"]
        self.assertEqual(apk_input["default"], "[]")
        self.assertIn("JSON array", apk_input["description"])

    def test_cache_step_passes_scope_env_verbatim(self) -> None:
        step = _step(
            self.build["jobs"]["download-tools"],
            name="Update Hidden Patch Bundle Cache",
        )
        env = step["env"]
        for var in (
            "BUILD_ALL_SOURCES",
            "UPDATED_SOURCES",
            "UPDATED_APPS",
            "APK_UPDATED_APPS",
        ):
            self.assertEqual(
                env[var],
                "${{ github.event.inputs." + var.lower() + " }}",
                var,
            )


class PersistSnapshotConsumptionTests(unittest.TestCase):
    """G3b / E-ARCH-6 + E-ARCH-7 + E-CORE-9 (workflow legs of the G2
    persist-snapshot work).

    create_release.py assembles persist-inputs BEFORE the destructive
    transfer cleanup and publish; the workflow must consume that
    snapshot (not wipe and re-assemble it after publish), save it to
    the cache even when a create-release step fails, and the persist
    job must bind itself to the run's RELEASE_TAG so the exclusions
    tag check in save_successful_state can fire.
    """

    @classmethod
    def setUpClass(cls) -> None:
        build = _load("build.yml")
        cls.create_release = build["jobs"]["create-release"]
        cls.persist = build["jobs"]["persist-successful-state"]

    def test_snapshot_step_prefers_the_preassembled_directory(self) -> None:
        step = _step(self.create_release, name="Snapshot Persist Inputs")
        self.assertIn("if [ -d persist-inputs ]", step["run"])
        # The old post-publish re-assembly wiped the snapshot first;
        # that is exactly the E-ARCH-5 hole being closed.
        self.assertNotIn("rm -rf persist-inputs", step["run"])
        # The manual assembly remains only as a fallback.
        self.assertIn("base-apk-inputs", step["run"])
        self.assertIn("virustotal_exclusions.json", step["run"])

    def test_snapshot_and_save_survive_create_release_step_failure(self) -> None:
        for name in ("Snapshot Persist Inputs", "Save Persist Inputs to Cache"):
            step = _step(self.create_release, name=name)
            self.assertIn("!cancelled()", step["if"], name)
            self.assertIn("skip_release == 'false'", step["if"], name)

    def test_persist_step_sets_release_tag(self) -> None:
        step = _step(self.persist, name="Save Resolved Patch and APK Versions")
        self.assertEqual(
            step["env"]["RELEASE_TAG"],
            "${{ needs.prepare-release-tag.outputs.release_tag }}",
        )


class RebuildReleaseDetailsValidationTests(unittest.TestCase):
    """G3b / E-ARCH-2 (workflow leg): the rebuild dispatch must
    validate that the target tag exists AND is published — a draft's
    assets are still mutable and its details archive may not exist.
    """

    def test_validation_requires_a_published_release(self) -> None:
        operations = _load("operations.yml")
        job = operations["jobs"]["rebuild-release-details"]
        step = _step(job, name="Validate Requested Release and Run")
        self.assertIn('gh release view "$RELEASE_TAG"', step["run"])
        self.assertIn("isDraft", step["run"])
        self.assertIn("requires a published release", step["run"])


class InstallDependenciesBeforeResolveTests(unittest.TestCase):
    """Batch N: the download-tools job must install Python
    dependencies BEFORE the resolve step.

    Run #21 failed at "Resolve Patch Tags and Compute Cache Key"
    with ModuleNotFoundError: No module named 'curl_cffi' because
    the install step ran after the resolve step.  The resolve
    script's cached-tag fallback imports src.patch_bundle_cache,
    which needs curl_cffi/PyGithub from requirements.txt.
    """

    def test_install_step_precedes_resolve_step(self) -> None:
        build = _load("build.yml")
        job = build["jobs"]["download-tools"]
        names = [step.get("name") for step in job.get("steps", [])]
        install_index = names.index("Install Python dependencies for tool download")
        resolve_index = names.index("Resolve Patch Tags and Compute Cache Key")
        self.assertLess(
            install_index,
            resolve_index,
            "dependencies must be installed before the resolve step",
        )

    def test_install_step_has_no_cache_hit_condition(self) -> None:
        # cache-restore runs after the resolve step, so its output is
        # not available when the install runs; a cache-hit condition
        # here would silently evaluate against an unset output.
        build = _load("build.yml")
        job = build["jobs"]["download-tools"]
        step = _step(job, name="Install Python dependencies for tool download")
        self.assertNotIn("cache-restore", step.get("if") or "")


if __name__ == "__main__":
    unittest.main()
