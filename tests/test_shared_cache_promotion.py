import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import stage_shared_base_apk_cache as stage_cache


class SharedCachePromotionTests(unittest.TestCase):
    def test_provider_is_provenance_not_eligibility(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "manifest.json"
            manifest.write_text("{}", encoding="utf-8")
            origin = Path(tmp) / "origin.json"

            for provider in ("apkmirror", "aurora-google-play", "google-play", "official-site", "unknown"):
                origin.write_text(json.dumps({"provider": provider}), encoding="utf-8")
                self.assertEqual(stage_cache._cache_provider(manifest), provider)

    def test_missing_origin_uses_unknown_provenance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "manifest.json"
            manifest.write_text("{}", encoding="utf-8")
            self.assertEqual(stage_cache._cache_provider(manifest), "unknown")

    def test_promotion_uses_require_japanese_policy_not_play_only(self) -> None:
        # HQ-4 R-1: cache promotion must validate and stage with
        # providers.require_japanese(app); google_play_only (False for
        # nearly all apps) must not weaken the gate.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            input_root = root / "inputs"
            build_root = root / "results"
            artifact_dir = input_root / "artifact"
            artifact_dir.mkdir(parents=True)
            build_root.mkdir()
            (build_root / "result.json").write_text(
                json.dumps(
                    {"status": "success", "app_name": "example", "source": "src"}
                ),
                encoding="utf-8",
            )
            apk = artifact_dir / "base.apk"
            apk.write_bytes(b"apk")
            (artifact_dir / "manifest.json").write_text(
                json.dumps(
                    {
                        "app_name": "example",
                        "source": "src",
                        "version": "1.0",
                        "path": "base.apk",
                    }
                ),
                encoding="utf-8",
            )

            with mock.patch.object(
                stage_cache, "INPUT_ROOT", input_root
            ), mock.patch.object(
                stage_cache, "BUILD_RESULT_ROOT", build_root
            ), mock.patch.object(
                stage_cache.providers,
                "configured_package",
                return_value="com.example.app",
            ), mock.patch.object(
                stage_cache.providers, "google_play_only", return_value=False
            ), mock.patch.object(
                stage_cache.providers, "require_japanese", return_value=True
            ) as policy, mock.patch.object(
                stage_cache.apk_identity, "validate_identity"
            ) as validate, mock.patch.object(
                stage_cache.apk_cache, "stage", return_value=apk
            ) as stage:
                self.assertEqual(stage_cache.main(), 0)

            policy.assert_called_with("example")
            self.assertIs(validate.call_args.kwargs["require_japanese"], True)
            self.assertIs(stage.call_args.kwargs["require_japanese"], True)


if __name__ == "__main__":
    unittest.main()
