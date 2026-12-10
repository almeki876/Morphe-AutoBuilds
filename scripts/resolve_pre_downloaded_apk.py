"""Resolve the shared pre-downloaded base APK and expose it to later steps."""

from __future__ import annotations

import json
import os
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
        # Audit m-5: forward only a clean numeric code.  A malformed
        # value used to travel verbatim into the build leg, where it
        # either crashed the gate or silently degraded it to
        # name-only matching.
        print(
            f"::warning::Ignoring non-numeric version_code "
            f"{version_code!r} in pre-downloaded manifest."
        )
        version_code = None
    github_env = os.getenv("GITHUB_ENV")
    if not github_env:
        raise RuntimeError("GITHUB_ENV is required")
    with Path(github_env).open("a", encoding="utf-8") as handle:
        handle.write(f"PRE_DOWNLOADED_APK={apk}\n")
        handle.write(f"PRE_DOWNLOADED_VERSION={version}\n")
        if version_code:
            handle.write(f"PRE_DOWNLOADED_VERSION_CODE={version_code}\n")
    print(f"Resolved pre-downloaded APK: {apk} (version {version})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
