"""PDCA reaudit-2 fix batch D regressions.

1. P-05: signer observations recorded in a download leg must travel
   (leg-meta bundle) to the tail job and be folded into the committed
   registry, so a later same-provider signer change actually stops.
   First observations and provider changes still never stop a build.
8. Floor repair must import only published, non-excluded legs.
9. An older-than-recorded upstream tag must stay in ``source_tags``
   (as the recorded tag) so downstream resolution does not re-resolve
   and revive the old bundle.
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import check_upstream_sources, draft_release, save_successful_state
from src import apk_identity

CERT_A = "a" * 64
CERT_B = "b" * 64
CERT_C = "c" * 64
CERT_D = "d" * 64


def _seed_registry(path: Path) -> None:
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "apps": {
                    "example": {
                        "providers": {
                            "unknown": {
                                "signer_sha256": [CERT_A],
                                "first_seen": "2026-12-01",
                                "last_seen": "2026-12-01",
                                "observations": 3,
                            }
                        }
                    }
                },
            }
        ),
        encoding="utf-8",
    )


class SignerDeltaTransportTests(unittest.TestCase):
    def test_leg_observation_reaches_registry_and_change_stops(self) -> None:
        from scripts import aggregate_signer_observations

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            leg_registry = root / "leg" / "signer-observations.json"
            leg_registry.parent.mkdir()
            _seed_registry(leg_registry)
            delta = root / "leg" / "signer-observations-delta.json"

            # Download leg: concrete provider, signer differs from the
            # unknown-origin seed. First observation: never stops.
            with mock.patch.dict(
                os.environ,
                {apk_identity.SIGNER_DELTA_ENV_VAR: str(delta)},
            ):
                decision = apk_identity.record_signer_observation(
                    "example", "apkmirror", (CERT_B,),
                    path=leg_registry, today="2026-12-15",
                )
            self.assertEqual(decision.action, "first-observation")
            self.assertTrue(delta.is_file(), "leg must emit a signer delta")

            # The leg workspace is discarded; only the delta travels
            # (leg-meta bundle -> signer-observations/<pair>/...).
            tail_registry = root / "signer-observations.json"
            _seed_registry(tail_registry)
            delta_dir = root / "signer-observations" / "example-morphe"
            delta_dir.mkdir(parents=True)
            (delta_dir / delta.name).write_bytes(delta.read_bytes())
            folded = aggregate_signer_observations.aggregate(
                root / "signer-observations", tail_registry, fold_tag="test"
            )
            self.assertEqual(folded, 1)
            registry = json.loads(tail_registry.read_text())
            entry = registry["apps"]["example"]["providers"]["apkmirror"]
            self.assertEqual(entry["signer_sha256"], [CERT_B])

            # Next run, same provider, different signer: TOFU stops,
            # and the recorded signer is not overwritten.
            decision = apk_identity.record_signer_observation(
                "example", "apkmirror", (CERT_C,),
                path=tail_registry, today="2026-12-16",
            )
            self.assertEqual(decision.action, "change")
            registry = json.loads(tail_registry.read_text())
            entry = registry["apps"]["example"]["providers"]["apkmirror"]
            self.assertEqual(entry["signer_sha256"], [CERT_B])
            self.assertEqual(len(registry["changes"]), 1)

            # A provider change alone still never stops.
            decision = apk_identity.record_signer_observation(
                "example", "fdroid", (CERT_D,),
                path=tail_registry, today="2026-12-16",
            )
            self.assertEqual(decision.action, "first-observation")

    def test_conflicting_leg_deltas_keep_first_and_record_change(self) -> None:
        from scripts import aggregate_signer_observations

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            registry = root / "signer-observations.json"
            _seed_registry(registry)
            delta_dir = root / "signer-observations"
            for pair, cert in (("example-one", CERT_B), ("example-two", CERT_C)):
                folder = delta_dir / pair
                folder.mkdir(parents=True)
                (folder / "signer-observations-delta.json").write_text(
                    json.dumps(
                        [
                            {
                                "app": "example",
                                "provider": "apkmirror",
                                "signer_sha256": [cert],
                                "action": "first-observation",
                                "date": "2026-12-15",
                            }
                        ]
                    ),
                    encoding="utf-8",
                )
            aggregate_signer_observations.aggregate(delta_dir, registry, fold_tag='test')
            data = json.loads(registry.read_text())
            entry = data["apps"]["example"]["providers"]["apkmirror"]
            # Deterministic order (sorted paths): first delta wins,
            # the conflicting one becomes a change record.
            self.assertEqual(entry["signer_sha256"], [CERT_B])
            self.assertEqual(len(data["changes"]), 1)
            self.assertEqual(
                data["changes"][0]["observed_signer_sha256"], [CERT_C]
            )

    def test_malformed_delta_fails_closed(self) -> None:
        from scripts import aggregate_signer_observations

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            registry = root / "signer-observations.json"
            _seed_registry(registry)
            delta_dir = root / "signer-observations" / "example-morphe"
            delta_dir.mkdir(parents=True)
            (delta_dir / "signer-observations-delta.json").write_text(
                "{not json", encoding="utf-8"
            )
            with self.assertRaises(ValueError):
                aggregate_signer_observations.aggregate(
                    root / "signer-observations", registry, fold_tag="test"
                )

    def test_delta_rides_leg_meta_bundle(self) -> None:
        self.assertIn(
            draft_release.KIND_SIGNER_OBSERVATIONS,
            draft_release.TRANSFER_BUNDLES[draft_release.BUNDLE_LEG_META],
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            status = root / "example-morphe-download.txt"
            status.write_text("status=success\n", encoding="utf-8")
            delta = root / "signer-observations-delta.json"
            delta.write_text("[]\n", encoding="utf-8")
            bundle = root / "leg-meta.tar"
            draft_release.create_transfer_bundle(
                draft_release.BUNDLE_LEG_META,
                [
                    (draft_release.KIND_DOWNLOAD_STATUS, status),
                    (draft_release.KIND_SIGNER_OBSERVATIONS, delta),
                ],
                bundle,
            )
            out = root / "out"
            counts = draft_release.restore_leg_meta_bundle(
                bundle, "example", "morphe", out,
                only={"signer-observations"},
            )
            restored = (
                out
                / "signer-observations"
                / "example-morphe"
                / "signer-observations-delta.json"
            )
            self.assertTrue(restored.is_file())
            self.assertEqual(counts["signer-observations"], 1)

    def test_provider_spellings_share_one_record(self) -> None:
        # Reaudit L-1: browser/fdroid-archive spellings are the same
        # distribution as their canonical provider.
        self.assertEqual(
            apk_identity.normalize_signer_provider("browser-apkmirror"),
            "apkmirror",
        )
        self.assertEqual(
            apk_identity.normalize_signer_provider("browser-uptodown"),
            "uptodown",
        )
        self.assertEqual(
            apk_identity.normalize_signer_provider("fdroid-archive"),
            "fdroid",
        )


def _details_report(
    details_root: Path,
    tag: str,
    app: str,
    source: str,
    package: str,
    code: int,
) -> None:
    folder = (
        details_root / tag / "apps" / app / "variants" / source / "developer"
    )
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "build-report.json").write_text(
        json.dumps(
            {
                "app_name": app,
                "source": source,
                "status": "success",
                "output_package": package,
                "output_version_code": code,
            }
        ),
        encoding="utf-8",
    )


class FloorRepairProofTests(unittest.TestCase):
    def _tree(self, tmp: str) -> tuple[Path, Path]:
        root = Path(tmp)
        details = root / "release-details"
        # Published tag, shipped leg.
        _details_report(details, "2026.01.01.0000", "brave", "dh6k",
                        "com.brave.browser", 200)
        # Unpublished tag (details committed before publish, publish
        # failed): its code must not enter the floors.
        _details_report(details, "2026.01.02.0000", "brave", "dh6k",
                        "com.brave.browser", 999)
        # Published tag but the leg was excluded (reconcile/VT).
        _details_report(details, "2026.01.03.0000", "tiktok", "icysymmetra",
                        "com.tiktok", 777)
        _details_report(details, "2026.01.03.0000", "brave", "dh6k",
                        "com.brave.browser", 300)
        floors = root / "floors.json"
        floors.write_text(json.dumps({"com.brave.browser": 100}))
        return details, floors

    def test_only_published_non_excluded_legs_import(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            details, floors = self._tree(tmp)
            changed = save_successful_state.repair_floors_from_release_details(
                details,
                floors,
                published_tags={"2026.01.01.0000", "2026.01.03.0000"},
                blocked_by_tag={
                    "2026.01.03.0000": {("tiktok", "icysymmetra")}
                },
            )
            self.assertTrue(changed)
            self.assertEqual(
                json.loads(floors.read_text()),
                {"com.brave.browser": 300},
            )

    def test_no_proof_no_import(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            details, floors = self._tree(tmp)
            with mock.patch.dict(os.environ, {}, clear=True):
                changed = (
                    save_successful_state.repair_floors_from_release_details(
                        details, floors
                    )
                )
            self.assertFalse(changed)
            self.assertEqual(
                json.loads(floors.read_text()), {"com.brave.browser": 100}
            )

    def test_archive_exclusions_block_their_leg(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            details, floors = self._tree(tmp)
            (details / "2026.01.03.0000" / "virustotal-exclusions.json").write_text(
                json.dumps(
                    {
                        "version": 1,
                        "release_tag": "2026.01.03.0000",
                        "exclusions": [
                            {"app_name": "tiktok", "source": "icysymmetra"}
                        ],
                    }
                ),
                encoding="utf-8",
            )
            save_successful_state.repair_floors_from_release_details(
                details,
                floors,
                published_tags={"2026.01.03.0000"},
            )
            self.assertEqual(
                json.loads(floors.read_text()),
                {"com.brave.browser": 300},
            )


class OlderUpstreamTagTests(unittest.TestCase):
    def test_older_tag_keeps_recorded_tag_in_source_tags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_file = root / "last-tags.json"
            state_file.write_text(json.dumps({"morphe": "v2.0.0"}))
            output = root / "github-output.txt"
            source = {
                "name": "morphe",
                "owner": "owner",
                "repo": "repo",
                "ref": "latest",
                "gitlab": False,
            }
            with (
                mock.patch.object(
                    check_upstream_sources, "STATE_FILE", state_file
                ),
                mock.patch.object(
                    check_upstream_sources,
                    "iter_sources_with_errors",
                    return_value=([source], []),
                ),
                mock.patch.object(
                    check_upstream_sources,
                    "resolve_source_tag",
                    return_value="v1.9.1",
                ),
                # Recorded release still exists (no proven
                # withdrawal): the fail-loud path below.  Without
                # this mock the probe would hit the real host.
                mock.patch.object(
                    check_upstream_sources,
                    "_recorded_release_withdrawn",
                    return_value=False,
                ),
                mock.patch.dict(
                    os.environ,
                    {
                        "GITHUB_OUTPUT": str(output),
                        "UPSTREAM_SOURCE_HEALTH_FILE": str(
                            root / "upstream-source-health.md"
                        ),
                    },
                ),
            ):
                # 2026-12-25 detection-health contract: older than
                # recorded is a named health failure (rc 1), not a
                # silent warning; the recorded tag is still handed
                # downstream below.
                self.assertEqual(check_upstream_sources.main(), 1)
            lines = dict(
                line.split("=", 1)
                for line in output.read_text().splitlines()
                if "=" in line
            )
            self.assertEqual(lines["any_updated"], "false")
            # The recorded (newer) tag is handed downstream, so
            # resolve_all uses it verbatim instead of re-resolving
            # the old hotfix bundle.
            self.assertEqual(
                json.loads(lines["source_tags"]), {"morphe": "v2.0.0"}
            )


class WorkflowWiringTests(unittest.TestCase):
    """The transport only counts if build.yml actually wires it."""

    def test_build_yml_signer_transport_and_repair_proof(self) -> None:
        workflow = (
            Path(__file__).resolve().parent.parent
            / ".github"
            / "workflows"
            / "build.yml"
        ).read_text(encoding="utf-8")
        # All three download stages emit the delta.
        self.assertEqual(
            workflow.count(
                "MORPHE_SIGNER_DELTA_PATH: signer-observations-delta.json"
            ),
            3,
        )
        self.assertIn(
            "--optional-entry-glob "
            "'signer-observations=signer-observations-delta.json'",
            workflow,
        )
        # Create-release and resume collect + fold the deltas.
        self.assertIn("vt-usage,signer-observations", workflow)
        self.assertIn(
            "download-results,vt-usage,signer-observations", workflow
        )
        self.assertEqual(
            workflow.count(
                "python3 scripts/aggregate_signer_observations.py"
            ),
            2,
        )
        # Floor repair receives its proof inputs.
        repair = workflow.split(
            "Repair Version Code Floors From Release Details", 1
        )[1]
        self.assertIn("RELEASE_TAG:", repair.split("- name:", 1)[0])
        self.assertIn("GITHUB_REPOSITORY:", repair.split("- name:", 1)[0])


if __name__ == "__main__":
    unittest.main()
