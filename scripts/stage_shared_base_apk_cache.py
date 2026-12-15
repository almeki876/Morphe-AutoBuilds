"""Stage durable Base APK cache candidates from the single shared input artifact."""

from __future__ import annotations

import inspect
import json
import logging
import os
from pathlib import Path

from src import apk_cache, apk_identity, providers
from src.versioning import VersionCandidate

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
INPUT_ROOT = Path(os.getenv("BASE_APK_SHARED_INPUT_DIR", "base-input-artifacts"))
BUILD_RESULT_ROOT = Path(os.getenv("BASE_APK_BUILD_RESULT_DIR", "build-results"))


def _successful_builds() -> set[tuple[str, str]]:
    successful: set[tuple[str, str]] = set()
    for path in BUILD_RESULT_ROOT.rglob("*.json") if BUILD_RESULT_ROOT.exists() else ():
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(payload, dict) or payload.get("status") != "success":
            continue
        app = str(payload.get("app_name") or "").strip()
        source = str(payload.get("source") or payload.get("patch_source") or "").strip()
        if app and source:
            successful.add((app, source))
    return successful


def _artifact_input(manifest_path: Path, manifest: dict) -> Path | None:
    raw = str(manifest.get("path") or "").strip()
    if not raw:
        return None
    candidate = manifest_path.parent / Path(raw).name
    return candidate if candidate.is_file() else None


def _origin(manifest_path: Path) -> dict | None:
    path = manifest_path.parent / "origin.json"
    if not path.is_file():
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        logging.warning("stage_shared_base_apk_cache: unreadable origin %s: %s", path, error)
        return None
    return payload if isinstance(payload, dict) else None


def _copy_origin_sidecar(manifest_path: Path, staged: Path) -> None:
    payload = _origin(manifest_path)
    if payload is None:
        return
    target = staged.with_name(staged.name + ".origin.json")
    try:
        target.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
    except OSError as error:
        logging.warning("Could not promote APK origin metadata %s: %s", manifest_path, error)


def _cache_provider(manifest_path: Path) -> str:
    """Return provider provenance without using provider as cache eligibility."""
    payload = _origin(manifest_path) or {}
    provider = str(payload.get("provider") or "unknown").strip()
    return provider or "unknown"


def _signer_observation_kwargs(app_name, provider):
    """PDCA P-05 wiring: pass app/provider to the signer-observation
    registry check in validate_identity (batch 9). Filtered by the
    callee signature so this tree also runs before that registry
    change is integrated; once integrated both kwargs flow through.
    """
    try:
        params = inspect.signature(apk_identity.validate_identity).parameters
    except (TypeError, ValueError):
        return {}
    kwargs = {"signer_app_name": app_name, "signer_provider": provider}
    return {key: value for key, value in kwargs.items() if key in params}


def main() -> int:
    successful = _successful_builds()
    if not successful:
        logging.info("No successful build reports; no Base APK cache candidates staged")
        return 0

    staged_count = 0
    staged_bytes = 0
    seen: set[tuple[str, str, str]] = set()
    manifests = sorted(INPUT_ROOT.rglob("manifest.json")) if INPUT_ROOT.exists() else []
    for manifest_path in manifests:
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            logging.warning("Ignoring invalid shared input manifest %s: %s", manifest_path, error)
            continue
        if not isinstance(manifest, dict):
            continue
        app = str(manifest.get("app_name") or "").strip()
        source = str(manifest.get("source") or "").strip()
        version = str(manifest.get("version") or "").strip()
        if (app, source) not in successful or not version:
            continue
        package = providers.configured_package(app)
        input_apk = _artifact_input(manifest_path, manifest)
        provider = _cache_provider(manifest_path)
        if not package or input_apk is None:
            logging.warning("Refusing durable cache promotion without a valid artifact for %s/%s", app, source)
            continue
        # A7-01: the download manifest records the arch the file was
        # fetched for; pass it through so the staged asset is keyed
        # with its arch.  Without it every promoted asset landed as
        # arch-unknown and _usable_candidate (RC-C C-A9) refused it
        # for any specific-arch request — the promotion leg only ever
        # served universal requests.  A missing arch keeps the old
        # arch-unknown behaviour and is logged.
        arch = str(manifest.get("arch") or "").strip() or None
        if arch is None:
            logging.warning(
                "Staging %s %s without an arch (manifest %s has none); "
                "restores for specific arches will refuse it",
                app, version, manifest_path,
            )
        key = (package, version, arch or "", str(input_apk.resolve()))
        if key in seen:
            continue
        seen.add(key)
        try:
            # W1-08: verify the signer pin at cache promotion too, so
            # a wrongly-signed artifact never enters the durable cache
            # through the staging leg. Kwarg only when a pin is set.
            signer_pin = providers.signing_cert_sha256(app)
            apk_identity.validate_identity(
                input_apk,
                package,
                VersionCandidate(name=version),
                # HQ #8: unpinned apps must at least carry a valid,
                # uniform signer set before entering the durable cache.
                require_signer=True,
                **(
                    {"expected_signing_cert_sha256": signer_pin}
                    if signer_pin
                    else {}
                ),
                **_signer_observation_kwargs(app, provider),
            )
        except apk_identity.ApkIdentityError as error:
            logging.warning("Refusing durable cache promotion for %s %s: %s", app, version, error)
            continue
        staged = apk_cache.stage(
            input_apk,
            package,
            version,
            provider,
            arch=arch,
        )
        if staged is not None:
            _copy_origin_sidecar(manifest_path, staged)
            staged_count += 1
            try:
                staged_bytes += staged.stat().st_size
            except OSError:
                staged_bytes += input_apk.stat().st_size

    # W2-46: size accounting for the staging leg, so cache growth
    # is visible in the run record rather than only in a census.
    logging.info("Staged %d verified Base APK cache candidate(s) from shared artifacts", staged_count)
    logging.info("Staged Base APK cache bytes this run: %d", staged_bytes)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
