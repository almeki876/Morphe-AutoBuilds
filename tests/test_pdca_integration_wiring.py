"""Integration wiring added while merging PDCA batches 1-13.

Covers the hand-offs no single batch owned: provider propagation
to the build leg's signer pin, VT scan-delta aggregation,
reconcile-exclusion pair mapping, and the fast-gate roster.
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import aggregate_vt_usage, ci_fast_gate, create_release
from scripts import resolve_pre_downloaded_apk
from src import provenance


class FastGateRosterTests(unittest.TestCase):
    def test_resume_e2e_in_fast_gate(self) -> None:
        self.assertIn(
            "tests.test_resume_draft_e2e", ci_fast_gate.FAST_GATE_MODULES
        )


class ProviderHandoverTests(unittest.TestCase):
    def test_resolve_forwards_provider(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "base-apk-input").mkdir()
            (root / "base-apk-input" / "app.apk").write_bytes(b"x")
            (root / "base-apk-input" / "manifest.json").write_text(
                json.dumps(
                    {
                        "version": "1.0",
                        "version_code": "10",
                        "provider": "fdroid",
                    }
                ),
                encoding="utf-8",
            )
            env_file = root / "env"
            env_file.write_text("", encoding="utf-8")
            cwd = os.getcwd()
            try:
                os.chdir(root)
                with mock.patch.dict(
                    os.environ, {"GITHUB_ENV": str(env_file)}
                ):
                    self.assertEqual(
                        resolve_pre_downloaded_apk.main(), 0
                    )
            finally:
                os.chdir(cwd)
            self.assertIn(
                "PRE_DOWNLOADED_PROVIDER=fdroid",
                env_file.read_text(encoding="utf-8"),
            )

    def test_resolve_rejects_malformed_provider(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "base-apk-input").mkdir()
            (root / "base-apk-input" / "app.apk").write_bytes(b"x")
            (root / "base-apk-input" / "manifest.json").write_text(
                json.dumps(
                    {"version": "1.0", "provider": "fdroid; rm -rf"}
                ),
                encoding="utf-8",
            )
            cwd = os.getcwd()
            try:
                os.chdir(root)
                with mock.patch.dict(
                    os.environ, {"GITHUB_ENV": str(root / "env")}
                ):
                    self.assertEqual(
                        resolve_pre_downloaded_apk.main(), 1
                    )
            finally:
                os.chdir(cwd)

    def test_recorded_provider_matches_app_arch_version(self) -> None:
        entries = [
            {
                "app_name": "app",
                "architecture": "universal",
                "version": "1.0",
                "provider": "google-play",
            },
            {
                "app_name": "app",
                "architecture": "arm64-v8a",
                "version": "1.0",
                "provider": "fdroid",
            },
        ]
        with mock.patch.object(
            provenance, "_read_entries", return_value=entries
        ):
            self.assertEqual(
                provenance.recorded_provider("app", "arm64-v8a", "1.0"),
                "fdroid",
            )
            self.assertIsNone(
                provenance.recorded_provider("app", "arm64-v8a", "2.0")
            )


class VtUsageAggregationTests(unittest.TestCase):
    def test_deltas_fold_into_ledger_once(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            delta_dir = root / "vt-usage"
            for leg, requests in (("a", 3), ("b", 4)):
                leg_dir = delta_dir / leg
                leg_dir.mkdir(parents=True)
                (leg_dir / "vt-usage-delta.json").write_text(
                    json.dumps(
                        {
                            "version": 1,
                            "day": "2026-12-15",
                            "requests": requests,
                            "source": "scan",
                        }
                    ),
                    encoding="utf-8",
                )
            (delta_dir / "bad.json").write_text(
                "{broken", encoding="utf-8"
            )
            ledger = root / "virustotal-api-usage.json"
            total = aggregate_vt_usage.aggregate(delta_dir, ledger)
            self.assertEqual(total, 7)
            payload = json.loads(ledger.read_text(encoding="utf-8"))
            day = payload["days"]["2026-12-15"]
            self.assertEqual(day["total"], 7)
            self.assertEqual(day["by_source"], {"scan": 7})


class ReconcilePairMappingTests(unittest.TestCase):
    def test_pair_from_build_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app-src.json").write_text(
                json.dumps(
                    {
                        "app_name": "my-app",
                        "source": "my-src",
                        "output_apks": ["my-app-arm64-v8a-my-src-v1.apk"],
                    }
                ),
                encoding="utf-8",
            )
            with mock.patch.object(
                create_release, "REPORT_ROOT", root
            ):
                self.assertEqual(
                    create_release._pair_for_apk_name(
                        "my-app-arm64-v8a-my-src-v1.apk"
                    ),
                    ("my-app", "my-src"),
                )

    def test_pair_from_name_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(
                create_release, "REPORT_ROOT", Path(tmp)
            ):
                self.assertEqual(
                    create_release._pair_for_apk_name(
                        "discord-arm64-v8a-venus-v351.11.apk"
                    ),
                    ("discord", "venus"),
                )
                self.assertIsNone(
                    create_release._pair_for_apk_name("random.apk")
                )


if __name__ == "__main__":
    unittest.main()
