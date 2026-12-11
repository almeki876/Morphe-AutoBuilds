import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = (ROOT / ".github/workflows/build.yml").read_text(encoding="utf-8")


def _step(step_id: str) -> str:
    marker = f"\n        id: {step_id}\n"
    marker_index = WORKFLOW.index(marker)
    start = WORKFLOW.rindex("\n      - name:", 0, marker_index)
    end = WORKFLOW.find("\n      - name:", marker_index)
    return WORKFLOW[start : end if end >= 0 else None]


def _named_step(name: str) -> str:
    marker = f"\n      - name: {name}\n"
    start = WORKFLOW.index(marker)
    end = WORKFLOW.find("\n      - name:", start + len(marker))
    return WORKFLOW[start : end if end >= 0 else None]


class TailscaleFallbackWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.primary = _step("download-apk-primary")
        cls.fallback = _step("tailscale-fallback")
        cls.retry = _step("download-apk-japan")
        cls.result = _step("download-apk")

    def test_primary_download_is_attempted_before_tailscale(self) -> None:
        self.assertLess(
            WORKFLOW.index("id: download-apk-primary"),
            WORKFLOW.index("id: tailscale-fallback"),
        )
        self.assertIn("continue-on-error: true", self.primary)

    def test_tailscale_fallback_is_not_limited_to_named_apps(self) -> None:
        self.assertIn(
            "if: ${{ steps.download-apk-primary.outcome == 'failure' && steps.download-apk-primary.outputs.deterministic_rejection != 'true' }}",
            self.fallback,
        )
        self.assertNotIn("matrix.app_name", self.fallback)

    def test_retry_requires_verified_japanese_egress(self) -> None:
        self.assertIn(
            "if: ${{ steps.verify-japan-egress.outcome == 'success' && steps.download-apk-primary.outputs.deterministic_rejection != 'true' }}",
            self.retry,
        )
        self.assertIn("continue-on-error: true", self.retry)

    def test_both_download_attempts_receive_exact_identity_metadata_key(self) -> None:
        secret = "VIRUSTOTAL_API_KEY: ${{ secrets.VIRUSTOTAL_API_KEY }}"
        self.assertIn(secret, self.primary)
        self.assertIn(secret, self.retry)

    def test_final_result_accepts_primary_or_japan_success(self) -> None:
        self.assertIn("if: ${{ always() }}", self.result)
        self.assertIn(
            "PRIMARY_OUTCOME: ${{ steps.download-apk-primary.outcome }}",
            self.result,
        )
        self.assertIn(
            "JAPAN_OUTCOME: ${{ steps.download-apk-japan.outcome }}",
            self.result,
        )

    def test_select_exit_node_step_is_in_the_text_chain(self) -> None:
        select = _step("select-tailscale-exit-node")
        self.assertIn(
            "if: ${{ steps.download-apk-primary.outcome == 'failure' && steps.download-apk-primary.outputs.deterministic_rejection != 'true' && steps.tailscale-fallback.outcome == 'success' }}",
            select,
        )
        self.assertIn("continue-on-error: true", select)
        self.assertLess(
            WORKFLOW.index("id: tailscale-fallback"),
            WORKFLOW.index("id: select-tailscale-exit-node"),
        )
        self.assertLess(
            WORKFLOW.index("id: select-tailscale-exit-node"),
            WORKFLOW.index("id: verify-japan-egress"),
        )

    def test_verify_japan_egress_gates_on_select_not_on_connect(self) -> None:
        verify = _step("verify-japan-egress")
        self.assertIn(
            "if: ${{ steps.select-tailscale-exit-node.outcome == 'success' }}",
            verify,
        )
        self.assertNotIn("steps.tailscale-fallback.outcome", verify)

    def test_final_result_consumes_all_three_outcomes(self) -> None:
        self.assertIn(
            "PROVIDER_RESCUE_OUTCOME: ${{ steps.download-apk-provider-rescue.outcome }}",
            self.result,
        )

    def test_shared_base_input_reaches_successful_cache_promotion_gate(self) -> None:
        base_input = _named_step("Upload Download Leg Outputs")
        cache_stage = _named_step("Stage Verified Cache Candidates from Shared Inputs")

        self.assertIn("always()", base_input)
        # The base APK archive uploads unbundled by suffix glob in
        # the same invocation as the leg-meta bundle carrying its
        # metadata; both ride only on a successful download.
        self.assertIn("base-apk-input/*.apk", base_input)
        self.assertIn("--bundle leg-meta.tar", base_input)
        self.assertIn('DOWNLOAD_OUTCOME" = "success"', base_input)
        self.assertNotIn("base-apk-cache-out/*", base_input)
        self.assertIn("steps.collect-transfer.outcome == 'success'", cache_stage)
        self.assertIn("scripts.stage_shared_base_apk_cache", cache_stage)


class TailscaleFallbackParsedChainTests(unittest.TestCase):
    """A2: the full production chain, asserted on parsed YAML.

    Production order/gating (download-apps since the AC-01 split):
    primary -> tailscale-fallback (connect) -> select-tailscale-exit-node
    -> verify-japan-egress -> download-apk-japan
    -> download-apk-provider-rescue -> download-apk (resolver, which
    consumes PRIMARY / JAPAN / PROVIDER_RESCUE outcomes).
    """

    @classmethod
    def setUpClass(cls) -> None:
        doc = yaml.safe_load(WORKFLOW)
        steps = doc["jobs"]["download-apps"]["steps"]
        cls.order = [step.get("id") for step in steps]
        cls.by_id = {step.get("id"): step for step in steps if step.get("id")}

    def test_full_chain_order(self) -> None:
        chain = [
            "download-apk-primary",
            "tailscale-fallback",
            "select-tailscale-exit-node",
            "verify-japan-egress",
            "download-apk-japan",
            "download-apk-provider-rescue",
            "download-apk",
        ]
        positions = [self.order.index(step_id) for step_id in chain]
        self.assertEqual(positions, sorted(positions))

    def test_select_step_gating_and_env(self) -> None:
        select = self.by_id["select-tailscale-exit-node"]
        self.assertEqual(
            select["if"],
            "${{ steps.download-apk-primary.outcome == 'failure' && steps.download-apk-primary.outputs.deterministic_rejection != 'true' && steps.tailscale-fallback.outcome == 'success' }}",
        )
        self.assertEqual(select["continue-on-error"], True)
        self.assertEqual(
            select["env"]["TS_EXIT_NODE"], "${{ vars.TS_EXIT_NODE }}"
        )
        self.assertIn("scripts.enable_tailscale_exit_node", select["run"])

    def test_verify_gates_on_select_step(self) -> None:
        verify = self.by_id["verify-japan-egress"]
        self.assertEqual(
            verify["if"],
            "${{ steps.select-tailscale-exit-node.outcome == 'success' }}",
        )
        self.assertEqual(verify["continue-on-error"], True)

    def test_japan_retry_gates_on_verify(self) -> None:
        japan = self.by_id["download-apk-japan"]
        self.assertEqual(
            japan["if"],
            "${{ steps.verify-japan-egress.outcome == 'success' && steps.download-apk-primary.outputs.deterministic_rejection != 'true' }}",
        )

    def test_provider_rescue_gating(self) -> None:
        rescue = self.by_id["download-apk-provider-rescue"]
        self.assertIn("always()", rescue["if"])
        self.assertIn("steps.download-apk-primary.outcome == 'failure'", rescue["if"])
        self.assertIn("steps.download-apk-japan.outcome != 'success'", rescue["if"])
        self.assertEqual(rescue["continue-on-error"], True)

    def test_resolver_consumes_all_three_outcome_env_vars(self) -> None:
        env = self.by_id["download-apk"]["env"]
        self.assertEqual(
            env["PRIMARY_OUTCOME"], "${{ steps.download-apk-primary.outcome }}"
        )
        self.assertEqual(
            env["JAPAN_OUTCOME"], "${{ steps.download-apk-japan.outcome }}"
        )
        self.assertEqual(
            env["PROVIDER_RESCUE_OUTCOME"],
            "${{ steps.download-apk-provider-rescue.outcome }}",
        )


if __name__ == "__main__":
    unittest.main()
