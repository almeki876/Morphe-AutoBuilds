"""Resolve the shared pre-downloaded base APK and expose it to later steps."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path


SUPPORTED_SUFFIXES = {".apk", ".apkm", ".apks", ".xapk"}


def find_input(root: Path) -> Path | None:
    return next(
        (
            path
            for path in sorted(root.rglob("*"))
            if path.is_file() and path.suffix.lower() in SUPPORTED_SUFFIXES
        ),
        None,
    )


def main() -> int:
    root = Path("base-apk-input")
    apk = find_input(root)
    if apk is None:
        print("::error::No pre-downloaded APK input was found.")
        return 1

    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    version = str(manifest["version"])
    # W1-05: forward the manifest's versionCode (recorded by
    # download_apks.py from the file itself) so the build leg can gate
    # on name AND code for pre-downloaded inputs. Manifests written
    # before this field existed simply omit the extra env var.
    version_code = manifest.get("version_code")
    if version_code is not None and (
        isinstance(version_code, bool)
        or not str(version_code).isdigit()
    ):
        # HQ-H-08: a present-but-malformed version_code must fail
        # loud, never be stripped with a warning.  Stripping silently
        # degraded the build leg's identity gate to name-only
        # matching, letting a same-name/different-code sibling build
        # (phone vs TV) pass.  (A manifest that omits the field
        # entirely keeps the legacy no-code behaviour above.)
        print(
            f"::error::Non-numeric version_code "
            f"{version_code!r} in pre-downloaded manifest; refusing "
            "to degrade the identity gate to name-only matching."
        )
        return 1
    # PDCA P-06: forward the serving provider so the build leg's
    # final gate applies the provider-aware signer pin.  A present
    # but malformed value fails loud, like version_code above: a
    # stripped provider would silently re-judge an F-Droid rebuild
    # against the developer pin.
    provider = manifest.get("provider")
    if provider is not None and not re.fullmatch(
        r"[a-z0-9][a-z0-9-]*", str(provider)
    ):
        print(
            f"::error::Malformed provider {provider!r} in "
            "pre-downloaded manifest; refusing to guess the "
            "signer-pin route."
        )
        return 1
    github_env = os.getenv("GITHUB_ENV")
    if not github_env:
        raise RuntimeError("GITHUB_ENV is required")
    with Path(github_env).open("a", encoding="utf-8") as handle:
        handle.write(f"PRE_DOWNLOADED_APK={apk}\n")
        handle.write(f"PRE_DOWNLOADED_VERSION={version}\n")
        if version_code:
            handle.write(f"PRE_DOWNLOADED_VERSION_CODE={version_code}\n")
        if provider:
            handle.write(f"PRE_DOWNLOADED_PROVIDER={provider}\n")
    print(f"Resolved pre-downloaded APK: {apk} (version {version})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
