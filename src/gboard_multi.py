"""Morphe multi-source patch integration (one leg, several bundles).

Gboard's Jason leg combines Jason's bundle with selected unique patches
from Adobo, Morning-Entree, Rambler Enhancements, GboardTweaks and
Encarnian on the same APK. PixelBoard, Panta and GboardSamsung are
separate side-by-side legs and never enter this adapter. Mi Fitness combines callMeBeyonder and
d3vv3 in one leg (user order 2026-12-26; conflict check: 9 patches,
distinct names/targets, no overlap). Normal apps continue to use a
single upstream bundle and its current defaults.

The adapter works at the Morphe command boundary so the existing APK download,
validation, reporting and signing pipeline stays unchanged. It asks the
*actual cached bundles* to generate an options file, keeps Jason's current
upstream defaults, and turns the supplemental bundles into explicit
allowlists from my-patch-config.json. Known semantic duplicates are suppressed
in favor of Jason's implementation so the original requested intent remains in
configuration without double-patching the same Gboard feature.
"""

from __future__ import annotations

import atexit
import json
import logging
import os
import subprocess
import tempfile
from pathlib import Path
from typing import Callable, Sequence

GBOARD_PACKAGE = "com.google.android.inputmethod.latin"
PRIMARY_SOURCE = "jason"
EXTRA_SOURCES = (
    "adobo",
    "morning-entree",
    "rambler-enhancements",
    "gboard-tweaks",
    "encarnian",
)

# Jason's current defaults already provide these same user-facing functions.
# Applying a second implementation from another bundle risks patching the same
# code/resources twice, so Jason wins for the overlapping feature.
CONFLICT_SUPPRESSED = {
    "adobo": {
        "Enable OCR feature",              # Jason: Enable OCR / Scan Text
        "Enable access points menu redesign",  # Jason: Access Points menu style
        "Enable key shape selection",      # Jason: Key Shape Selection
    },
    "morning-entree": {
        "Change package name",             # Jason: Package Rename
    },
    "rambler-enhancements": {
        "App Name & ID",                   # Jason: Package Rename
    },
    "gboard-tweaks": {
        "KeyShortcut",                     # Jason: Long-Press Editing Shortcuts
    },
    "encarnian": {
        "Encarnian Frosted Glass",         # Jason: Frosted Glass
        "Rounded Keyboard Panel + Toolbar Clearance",  # Jason: Rounded Keyboard Panel
    },
}

# The four Gboard legs install side by side, so each leg's output
# identity is fixed here / in my-patch-config.json and re-checked on
# the finished APK (src.__main__._verify_output_identity).
GBOARD_LEG_IDENTITIES = {
    "jason": ("dev.jason.com.google.android.inputmethod.latin", "GboardWu"),
    "pixelboard": ("com.akshaykadam.pixelboard", "PixelBoard"),
    "panta": ("dev.mozkey.panta.gboard", "Panta"),
    "gboard-samsung": (
        "gboardsamsung.com.google.android.inputmethod.latin",
        "GboardSamsung",
    ),
}

# app -> (primary source, extra sources, restrict primary to force_enable)
MULTI_SOURCE_GROUPS = {
    "gboard": (PRIMARY_SOURCE, EXTRA_SOURCES, False),
    "mi-fitness": ("callmebeyonder", ("d3vv3",), True),
}
GROUP_PACKAGES = {
    "gboard": GBOARD_PACKAGE,
    "mi-fitness": "com.xiaomi.wearable",
}

_TEMP_FILES: list[Path] = []


def _cleanup_temp_files() -> None:
    for path in _TEMP_FILES:
        path.unlink(missing_ok=True)


atexit.register(_cleanup_temp_files)


def _find_bundle(source: str) -> Path:
    root = Path("tools") / source
    candidates = sorted(
        (path for path in root.glob("*.mpp") if path.is_file()),
        key=lambda path: (path.stat().st_mtime_ns, path.name),
        reverse=True,
    )
    if not candidates:
        raise RuntimeError(
            f"Gboard multi-source build requires an .mpp bundle in {root}"
        )
    return candidates[0]


def _requested_selection(source: str, app: str = "gboard") -> set[str]:
    data = json.loads(Path("my-patch-config.json").read_text(encoding="utf-8"))
    for entry in data.get("patch_list", []):
        if entry.get("app_name") == app and entry.get("source") == source:
            return {
                str(name)
                for name in (entry.get("force_enable") or [])
                if str(name).strip()
            }
    raise RuntimeError(f"Missing {app} patch config for supplemental source {source}")


def _effective_selection(source: str, app: str = "gboard") -> set[str]:
    return _requested_selection(source, app) - CONFLICT_SUPPRESSED.get(source, set())


def _bundle_entry(options: list[dict], bundle: Path) -> dict:
    for entry in options:
        source = str((entry.get("meta") or {}).get("source") or "")
        if Path(source).name == bundle.name:
            return entry
    raise RuntimeError(
        f"Morphe options-create did not produce an entry for {bundle.name}"
    )


def _restrict_bundle(entry: dict, requested: set[str], source: str) -> None:
    patches = entry.get("patches")
    if not isinstance(patches, dict):
        raise RuntimeError(f"Invalid Morphe options JSON for {source}: patches missing")

    by_casefold = {name.casefold(): name for name in patches}
    missing = sorted(name for name in requested if name.casefold() not in by_casefold)
    if missing:
        raise RuntimeError(
            f"Gboard {source} requested patch(es) no longer exist: {', '.join(missing)}"
        )

    # Supplemental bundles are exceptions to the normal upstream-default rule:
    # explicitly turn every compatible/universal patch off, then enable only
    # the conflict-reviewed additions recorded in my-patch-config.json.
    for value in patches.values():
        if isinstance(value, dict):
            value["enabled"] = False

    for requested_name in requested:
        canonical = by_casefold[requested_name.casefold()]
        value = patches[canonical]
        if not isinstance(value, dict):
            raise RuntimeError(
                f"Invalid Morphe options JSON for {source}/{canonical}"
            )
        value["enabled"] = True


def _pin_jason_identity(primary_entry: dict) -> None:
    """Fix the Jason leg package/app name in the generated options.

    Jason's defaults already rename to dev.jason.* / GboardWu, but the
    four-leg side-by-side contract must not drift if upstream changes
    a default: set both options explicitly and fail if the patch or
    its options disappear.
    """
    patches = primary_entry.get("patches")
    if not isinstance(patches, dict):
        raise RuntimeError("Invalid Morphe options JSON for jason: patches missing")
    rename = patches.get("Package Rename")
    if not isinstance(rename, dict):
        raise RuntimeError("Jason Package Rename patch no longer exists")
    package, app_name = GBOARD_LEG_IDENTITIES["jason"]
    rename["enabled"] = True
    options = rename.get("options")
    if not isinstance(options, dict):
        options = {}
        rename["options"] = options
    options["package_name"] = package
    options["app_display_name"] = app_name


def _create_options_file(
    command: Sequence[str],
    primary_bundle: Path,
    extra_bundles: dict[str, Path],
    app: str = "gboard",
) -> Path:
    try:
        jar_index = list(command).index("-jar")
    except ValueError as error:
        raise RuntimeError("Could not locate Morphe CLI -jar argument") from error
    if jar_index + 1 >= len(command):
        raise RuntimeError("Morphe CLI jar path is missing")

    tmp = tempfile.NamedTemporaryFile(
        mode="w", suffix=f"-{app}-options.json", delete=False, encoding="utf-8"
    )
    tmp.close()
    options_path = Path(tmp.name)
    _TEMP_FILES.append(options_path)

    java_prefix = list(command[: jar_index + 2])
    options_cmd = [
        *java_prefix,
        "options-create",
        "-p",
        str(primary_bundle),
    ]
    _primary, extra_sources, restrict_primary = MULTI_SOURCE_GROUPS[app]
    for source in extra_sources:
        options_cmd.extend(["-p", str(extra_bundles[source])])
    options_cmd.extend(
        ["--filter-package-name", GROUP_PACKAGES[app], "--out", str(options_path)]
    )

    logging.info(
        "%s multi-source: generating options from actual bundles", app
    )
    # P-07 / reaudit2 H-2: options-create loads the third-party
    # bundles, so this child gets the same sanitized environment
    # as run_process children (no credentials, no runner
    # step-injection files) instead of inheriting the job env.
    from src import utils

    result = subprocess.run(
        options_cmd,
        capture_output=True,
        text=True,
        check=False,
        timeout=300,
        env=utils.sanitized_child_env(),
    )
    if result.returncode != 0:
        detail = "\n".join(
            part.strip() for part in (result.stdout, result.stderr) if part.strip()
        )
        raise RuntimeError(
            f"Morphe options-create failed for {app} multi-source build"
            + (f": {detail[-2000:]}" if detail else "")
        )

    try:
        options = json.loads(options_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise RuntimeError(f"Morphe produced invalid {app} options JSON") from error
    if not isinstance(options, list):
        raise RuntimeError(f"Morphe {app} options JSON must be an array")

    # Gboard: Jason defaults are the baseline, only supplemental bundles
    # are restricted. Mi Fitness: both bundles are restricted to the
    # conflict-reviewed explicit lists (9 patches total).
    primary_entry = _bundle_entry(options, primary_bundle)
    if restrict_primary:
        _restrict_bundle(
            primary_entry, _effective_selection(_primary, app), _primary
        )
    for source in extra_sources:
        entry = _bundle_entry(options, extra_bundles[source])
        _restrict_bundle(entry, _effective_selection(source, app), source)
    if app == "gboard":
        _pin_jason_identity(primary_entry)

    options_path.write_text(
        json.dumps(options, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return options_path


def prepare_morphe_command(command: Sequence[str]) -> list[str]:
    """Return a multi-source command, or the original command unchanged."""
    cmd = list(command)
    app = os.getenv("APP_NAME") or ""
    group = MULTI_SOURCE_GROUPS.get(app)
    if group is None or os.getenv("SOURCE") != group[0]:
        return cmd
    primary_source, extra_sources, _restrict = group
    if "patch" not in cmd:
        return cmd
    if "--options-file" in cmd:
        raise RuntimeError(
            f"{app} multi-source adapter cannot merge an existing --options-file"
        )

    try:
        primary_index = cmd.index("-p")
    except ValueError as error:
        raise RuntimeError(
            f"{app} multi-source requires the current Morphe nested -p syntax"
        ) from error
    if primary_index + 1 >= len(cmd):
        raise RuntimeError(f"{app} primary patch bundle is missing")

    primary_bundle = Path(cmd[primary_index + 1])
    extra_bundles = {source: _find_bundle(source) for source in extra_sources}
    options_path = _create_options_file(cmd, primary_bundle, extra_bundles, app)

    # --exclusive is global across all bundles. The generated options file
    # already contains per-bundle enabled states, so keeping --exclusive would
    # incorrectly erase Jason's default set. Gboard also intentionally removes
    # --continue-on-error: every selected patch in the integrated build must
    # succeed or the build must fail visibly.
    cmd = [
        arg for arg in cmd
        if arg not in {"--exclusive", "--continue-on-error"}
    ]
    primary_index = cmd.index("-p")
    insert_at = primary_index + 2
    extra_args: list[str] = []
    for source in extra_sources:
        extra_args.extend(["-p", str(extra_bundles[source])])
    cmd[insert_at:insert_at] = extra_args

    # Global option: place it immediately before the APK positional argument.
    cmd[-1:-1] = ["--options-file", str(options_path)]
    logging.info(
        "%s multi-source enabled: primary %s + extras %s",
        app,
        primary_source,
        {s: sorted(_effective_selection(s, app)) for s in extra_sources},
    )
    for source, suppressed in CONFLICT_SUPPRESSED.items():
        requested = _requested_selection(source)
        skipped = sorted(requested.intersection(suppressed))
        if skipped:
            logging.info(
                "Gboard conflict suppression (%s; Jason equivalent wins): %s",
                source,
                skipped,
            )
    return cmd


def install() -> None:
    """Install the narrowly scoped command adapter once per Python process."""
    from src import utils

    original: Callable = utils.run_process
    if getattr(original, "_gboard_multi_installed", False):
        return

    def wrapped(command, *args, **kwargs):
        return original(prepare_morphe_command(command), *args, **kwargs)

    wrapped._gboard_multi_installed = True  # type: ignore[attr-defined]
    utils.run_process = wrapped
