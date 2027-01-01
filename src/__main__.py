"""
APK build entrypoint.

Workflow:
  1. Download tools (CLI + patch bundle) and input APK.
  2. Apply patches to the untouched signed APK (or signed split base).
  3. Optionally merge the patched base with its split modules via APKEditor.
  4. Strip unwanted native libs for the target architecture.
  5. Sign the patched APK with apksigner.

Supported patching systems
--------------------------
Morphe CLI  (.mpp patch bundle)
  patch --patches <bundle> --out <out> [flags] <input>

ReVanced CLI v4.x  (revanced-cli-4.*.jar)  [patcher v17-v19]
  patch -b <bundle> --out <out> [--exclusive] [-i "Name"] [-e "Name"] <input>
  (-i = --include, -e = --exclude)

ReVanced CLI v5.x  (revanced-cli-5.*.jar)  [patcher v21]  ← use for YuzuMikan404
  patch -b <bundle> --out <out> [--exclusive] [-e "Name"] [-d "Name"] <input>
  (-e = --enable, -d = --disable)

ReVanced CLI v6+   (revanced-cli-6.*.jar)  [patcher v22 — INCOMPATIBLE with v21 patches]
  Same flags as v5, but patch bundles built against patcher v21 will fail to load.

ReVanced CLI legacy / v3  (any other *-all.jar)
  patch --patches <bundle> --out <out> [-i "Name"] [-e "Name"] <input>

patches/<app>-<source>.txt syntax
----------------------------------
  + Patch Name   →  enable / include this patch  (--exclusive mode activated)
  - Patch Name   →  disable / exclude this patch
  # …            →  comment, ignored

my-patch-config.json "options" syntax
--------------------------------------
Each entry in patch_list may carry an optional "options" array:

  {
    "app_name": "youtube",
    "source": "revanced-anddea",
    "options": [
      { "patch": "Custom branding name for YouTube", "key": "appName", "value": "YouTube" },
      { "patch": "Some boolean patch",               "key": "enable",  "value": true },
      { "patch": "Some list patch",                  "key": "items",   "value": ["a","b"] }
    ]
  }

These become  --options=<key>=<value>  arguments passed to the CLI,
matching the behaviour of Enhancify's editOptions()/patchApp() flow.
Options are silently ignored for Morphe CLI (which does not support them).
"""

import fnmatch
import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import traceback
import zipfile
from dataclasses import dataclass, field
from os import getenv
from pathlib import Path
from sys import exit
from typing import Any, Callable

from src import versioning
from src.versioning import VersionCandidate, canonical_version
from src import (
    apk_cache,
    apk_identity,
    apk_validation,
    cli_compat,
    console_output,
    downloader,
    manifest_split_fix,
    provenance,
    provider_breaker,
    providers,
    run_budget,
    utils,
    version_code_floor,
)


def _console_print(message: str = "") -> None:
    """Write status text without letting a legacy Windows encoding fail a build."""
    console_output.safe_print(message, flush=True)


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

class BuildFailure(RuntimeError):
    """A build failure with a stable category for workflow metadata."""

    def __init__(self, category: str, message: str) -> None:
        super().__init__(message)
        self.category = category
        self.message = message


def _failure_from(error: Exception, default: str = "APK_VALIDATION_FAILED") -> BuildFailure:
    """BuildFailure preserving a structured error's code (HQ-M-14).

    Identity/validation errors carry machine-readable codes
    (APK_PACKAGE_MISMATCH, APK_VERSION_MISMATCH, APK_ABI_UNAVAILABLE,
    ...).  Collapsing every one to APK_VALIDATION_FAILED destroyed
    cause classification and retry decisions downstream.
    """
    code = getattr(error, "code", None)
    return BuildFailure(code if isinstance(code, str) and code else default, str(error))

@dataclass
class PatchOption:
    """A single key/value option for a specific patch, as read from my-patch-config.json."""
    patch: str
    key: str
    value: Any  # str | bool | int | list[str]

    def to_cli_flag(self) -> str:
        """Render as  --options=key=value  for ReVanced CLI v5+."""
        v = self.value
        if isinstance(v, bool):
            encoded = "true" if v else "false"
        elif isinstance(v, list):
            # ReVanced CLI expects repeated --options flags for array values;
            # the caller is responsible for expanding lists (see _build_option_flags).
            encoded = str(v[0]) if v else ""
        else:
            encoded = str(v)
        return f"--options={self.key}={encoded}"


@dataclass
class PatchConfig:
    """Parsed representation of one entry in my-patch-config.json."""
    app_name: str
    source: str
    options: list[PatchOption] = field(default_factory=list)
    disable: list[str] = field(default_factory=list)
    force_enable: list[str] = field(default_factory=list)
    required: list[str] = field(default_factory=list)
    # Declared patched-output identity for bundles whose default patch
    # set renames the package / rewrites versionCode without a
    # configured packageName*/versionCode option (observed live
    # 2026-12-26, 46-leg target build 51941383899).  These are read
    # only by _declared_output_identity; they are never passed to
    # the patch CLI as options.
    output_package: str | None = None
    output_version_code: int | None = None
    output_identity_note: str | None = None

    @classmethod
    def from_dict(cls, d: dict) -> "PatchConfig":
        raw_options = d.get("options") or []
        options = [
            PatchOption(
                patch=o["patch"],
                key=o["key"],
                value=o["value"],
            )
            for o in raw_options
            if "patch" in o and "key" in o and "value" in o
        ]
        disable = d.get("disable") or []
        force_enable = d.get("force_enable") or []
        required = d.get("required") or d.get("required_patches") or []
        output_package = d.get("output_package")
        output_version_code = d.get("output_version_code")
        output_identity_note = d.get("output_identity_note")
        return cls(
            app_name=d["app_name"],
            source=d["source"],
            options=options,
            disable=disable,
            force_enable=force_enable,
            required=required,
            output_package=(
                output_package.strip()
                if isinstance(output_package, str) and output_package.strip()
                else None
            ),
            output_version_code=(
                output_version_code
                if isinstance(output_version_code, int)
                and not isinstance(output_version_code, bool)
                and output_version_code > 0
                else None
            ),
            output_identity_note=(
                output_identity_note.strip()
                if isinstance(output_identity_note, str)
                and output_identity_note.strip()
                else None
            ),
        )


_PACKAGE_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$")


def _declared_output_identity(
    package: str,
    source: str,
    patch_config: "PatchConfig",
    expected_version_code: str | None = None,
) -> tuple[set[str], set[str]]:
    """Package names / versionCodes the selected patches intentionally set.

    GmsCore-support patches rename the output package (the configured
    ``packageName*`` option, e.g. bill.youtube; Morphe's bundle defaults
    to app.morphe.<rest> for com.google.* apps, observed live
    2026-12-10) and Change-version-code rewrites versionCode. The
    patched-output identity gate must accept exactly those declared
    values -- and nothing else -- or every YouTube build fails after
    patching. Download/input gates never use this.
    """
    packages: set[str] = set()
    codes: set[str] = set()
    if patch_config.output_package and _PACKAGE_NAME_RE.match(
        patch_config.output_package
    ):
        packages.add(patch_config.output_package)
    if patch_config.output_version_code:
        codes.add(str(patch_config.output_version_code))
    for option in patch_config.options:
        value = option.value
        if option.key.startswith("packageName") and isinstance(value, str):
            if _PACKAGE_NAME_RE.match(value.strip()):
                packages.add(value.strip())
        elif option.key == "versionCode" and str(value).strip().isdigit():
            codes.add(str(value).strip())
    if source == "morphe" and package.startswith("com.google."):
        packages.add("app.morphe." + package.removeprefix("com.google."))
    if source == "morphe" and package in (
        "com.google.android.youtube",
        "com.google.android.apps.youtube.music",
    ):
        # Morphe's bundle rewrites versionCode to INT_MAX by default
        # for YouTube / YouTube Music (Change version code, no
        # configured option): observed live 2026-12-10 (front split
        # rerun 48568849291, both Morphe legs).
        codes.add("2147483647")
    if source == "docbt" and package == "com.google.android.apps.magazines":
        # docbt's Google News bundle renames by default (no configured
        # option): <stock>.morphe observed live 2026-12-11 (back split
        # run 48571405526, Build google-news with docbt).
        packages.add(package + ".morphe")
    if source == "durgesh0505" and package == "com.instagram.barcelona":
        # durgesh0505's Threads bundle renames by default (no configured
        # option): <stock>.morphe observed live 2026-12-11 (front split
        # run 48649207823, Build threads with durgesh0505).
        packages.add(package + ".morphe")
    if package == "com.google.android.inputmethod.latin":
        # Four Gboard legs install side by side; each leg's renamed
        # package is fixed (src.gboard_multi.GBOARD_LEG_IDENTITIES)
        # and re-checked exactly in _verify_output_identity.
        from src.gboard_multi import GBOARD_LEG_IDENTITIES

        identity = GBOARD_LEG_IDENTITIES.get(source)
        if identity is not None:
            packages.add(identity[0])
    # Bundle-default renames / versionCode rewrites observed live
    # 2026-12-11 (back split run 48601618381): each declaration is
    # scoped to the exact source + package that produced it.
    if source == "lavinhoque33" and package == "com.google.android.youtube":
        packages.add("anddea.youtube")
    if (
        source == "lavinhoque33"
        and package == "com.google.android.apps.youtube.music"
    ):
        packages.add("anddea.youtube.music")
    if source == "rookie" and package == "com.google.android.apps.photos":
        packages.add("app.morphe.android.apps.photos")
    if source == "ajstrick81" and package == "com.netflix.ninja":
        # Clone Netflix is default-on in this bundle (.clone suffix).
        packages.add(package + ".clone")
    if (
        source == "ajstrick81-clone"
        and package == "com.amazon.amazonvideo.livingroom"
    ):
        packages.add(package + ".mod")
    if (
        source == "ajstrick81"
        and package == "com.amazon.amazonvideo.livingroom"
        and expected_version_code
        and expected_version_code.strip().isdigit()
    ):
        # Disable auto-updates bumps versionCode by exactly
        # 10,000,000 (606024070 -> 616024070 observed live).
        codes.add(str(int(expected_version_code.strip()) + 10_000_000))
    # The versionCode floor gate raises a below-maximum build to the
    # package's published historical maximum before signing
    # (AdGuard 10330100 -> 42421001, 2026-12-13); that exact code is
    # a declared output identity, for the stock and renamed package.
    # PDCA P-70: declare the floor code only when the floor gate
    # can actually produce it — the expected base code is below
    # that package's floor, or unknown.  A base already at/above
    # the floor keeps its own code, so the floor code appearing
    # anyway is an undeclared rewrite and must not pass.  A corrupt
    # registry is not swallowed into "no floors": it propagates so
    # the build fails naming the registry instead of a misleading
    # identity mismatch (apply_floor would fail closed later).
    floors = version_code_floor.load_floors()
    expected_code = (
        int(expected_version_code.strip())
        if expected_version_code and expected_version_code.strip().isdigit()
        else None
    )
    for candidate_package in {package} | packages:
        floor = floors.get(candidate_package)
        if floor and (expected_code is None or expected_code < floor):
            codes.add(str(floor))
    packages.discard(package)
    return packages, codes


def _load_patch_config(app_name: str, source: str) -> PatchConfig:
    """Read my-patch-config.json and return the matching PatchConfig (or an empty one)."""
    config_path = Path("my-patch-config.json")
    if not config_path.exists():
        return PatchConfig(app_name=app_name, source=source)

    raw = json.loads(config_path.read_text(encoding="utf-8"))
    for entry in raw.get("patch_list", []):
        if entry.get("app_name") == app_name and entry.get("source") == source:
            return PatchConfig.from_dict(entry)

    return PatchConfig(app_name=app_name, source=source)


# ---------------------------------------------------------------------------
# CLI version detection
# ---------------------------------------------------------------------------

def _cli_version(cli: Path) -> str:
    """Return a simple version tag: 'morphe', 'v4', 'v5plus', or 'legacy'.

    Patcher compatibility:
      CLI v4.x  → patcher v17-v19  (old Patch<BytecodeContext> class style)
      CLI v5.x  → patcher v21      (bytecodePatch DSL)
      CLI v6.x+ → patcher v22+     (BREAKING: incompatible with v21 patches)

    Thin wrapper kept for backward compatibility with existing call sites;
    the actual classification now lives in src/cli_compat.py so it's defined
    in exactly one place.
    """
    return cli_compat.detect_cli_kind(cli)


# ---------------------------------------------------------------------------
# Patch flag helpers
# ---------------------------------------------------------------------------


def _resolve_patch_flags(
    enable_names: list[str],
    disable_names: list[str],
    enable_flag: str,
    disable_flag: str,
) -> tuple[list[str], list[str]]:
    """One dedup/conflict rule for every patch-selection route.

    Names are deduplicated case-insensitively (first spelling wins)
    and an explicit disable always wins over an enable of the same
    patch: a config disable exists because that patch must not run
    (e.g. zalo/kazexor "Inbox Privacy Declutter & Compact Layout",
    whose dependency throws), so no route may re-enable it through
    a txt "+" line or a force_enable entry.  Before 2027-01-01 the
    txt route could emit both -e and -d for one patch and every
    route could emit duplicate flags.
    """
    def _clean(names: list[str]) -> list[str]:
        cleaned = []
        for name in names:
            name = name.strip()
            if not name:
                raise ValueError("patch name must not be empty")
            cleaned.append(name)
        return cleaned

    disable_names = _clean(disable_names)
    enable_names = _clean(enable_names)
    disables: list[str] = []
    disabled_keys: set[str] = set()
    for name in disable_names:
        key = name.casefold()
        if key not in disabled_keys:
            disabled_keys.add(key)
            disables.extend([disable_flag, name])
    enables: list[str] = []
    seen: set[str] = set()
    for name in enable_names:
        key = name.casefold()
        if key in seen or key in disabled_keys:
            continue
        seen.add(key)
        enables.extend([enable_flag, name])
    return enables, disables


def _reject_disable_only_on_non_morphe(
    cli_ver: str,
    enables: list[str],
    disables: list[str],
    app_name: str,
) -> None:
    """Fail closed on a disable-only selection for non-Morphe CLIs.

    Disable-only (no enables, some disables) is proven only on the
    Morphe CLI (run 53082850062, zalo/kazexor: -d alone kept the
    bundle defaults minus the disabled patch).  On every other CLI
    kind the same flag shape is unproven and plausibly wrong:
    v5plus/reseam select explicitly (reseam is --preset none plus
    --enable, so disable-only would select nothing), and v4/legacy
    spell disable as the exclude flag -e next to include -i.
    Silently emitting it could widen the selection to bundle
    defaults (the disabled patch runs) or narrow it to nothing;
    neither may ship unnoticed (2027-01-01 judicial finding).
    """
    if not enables and disables and cli_ver != "morphe":
        raise BuildFailure(
            "PATCH_SELECTION_FAILED",
            f"disable-only patch selection for {app_name} is only "
            f"proven on the Morphe CLI, not on {cli_ver!r}; refusing "
            "to guess whether it keeps bundle defaults minus the "
            "disabled patch(es)",
        )


def _build_patch_flags(
    app_name: str,
    source: str,
    cli_ver: str,
    patch_config: "PatchConfig",
    tools_dir: Path,
) -> tuple[list[str], list[str]]:
    """
    パッチバンドルの patches-list.json から use=true のパッチを自動収集し、
    (enable_flags, disable_flags) を返す。

    patches-list.json が存在しない場合は patches/<app>-<source>.txt にフォールバック。

    For Morphe CLI / ReVanced v5+:
      enable  → -e "Name"
      disable → -d "Name"
    For ReVanced v4.x:
      enable  → -i "Name"
      disable → -e "Name"
    """
    if cli_ver in ("v5plus", "morphe", "reseam"):
        enable_flag  = "-e"
        disable_flag = "-d"
    else:
        enable_flag  = "-i"
        disable_flag = "-e"

    # パッチバンドルのpkgName取得
    PKG_MAP = {
        ("youtube",       "morphe"):          "com.google.android.youtube",
        ("youtube-music", "morphe"):          "com.google.android.apps.youtube.music",
        ("youtube",       "revanced-anddea"): "com.google.android.youtube",
        ("youtube-music", "revanced-anddea"): "com.google.android.apps.youtube.music",
    }
    pkg_name = PKG_MAP.get((app_name, source)) or providers.configured_package(
        app_name
    )

    # tools/<source>/patches-list.json を探す
    patches_list_path = tools_dir / source / "patches-list.json"

    if patches_list_path.exists() and pkg_name:
        try:
            raw = json.loads(patches_list_path.read_text(encoding="utf-8"))
            # Morphe: {"version":..., "patches":[...]}
            # Anddea: {"version":..., "patches":[...]}
            patch_list = raw["patches"] if isinstance(raw, dict) else raw

            disable_set = {d.lower() for d in patch_config.disable}
            force_enable_set = {f for f in patch_config.force_enable}

            # PDCA P-74: a type-drifted patches-list.json must fail
            # closed, never be silently reinterpreted.  ``use:
            # "false"`` (a string) used to ENABLE the patch, an empty
            # name produced ``-e ""``, and a duplicated name produced
            # the flag twice.  Validate the shape before selecting.
            if not isinstance(patch_list, list):
                raise ValueError("patches-list.json patches must be a list")
            enables: list[str] = []
            seen_names: set[str] = set()
            for patch in patch_list:
                if not isinstance(patch, dict):
                    raise ValueError("patches-list.json entry is not an object")
                name = patch.get("name", "")
                if not isinstance(name, str) or not name.strip():
                    raise ValueError(
                        "patches-list.json entry has an empty or non-string name"
                    )
                name = name.strip()
                for flag_key in ("use", "default"):
                    if flag_key in patch and not isinstance(patch[flag_key], bool):
                        raise ValueError(
                            f"patches-list.json entry {name!r} has a "
                            f"non-boolean {flag_key!r}: {patch[flag_key]!r}"
                        )
                use = patch.get("use", patch.get("default", True))
                # compatiblePackages チェック
                compat = patch.get("compatiblePackages") or []
                if isinstance(compat, dict):
                    pkg_names = list(compat.keys())
                elif isinstance(compat, list) and all(
                    isinstance(c, dict) for c in compat
                ):
                    pkg_names = [
                        c.get("packageName", c.get("name", "")) for c in compat
                    ]
                else:
                    raise ValueError(
                        f"patches-list.json entry {name!r} has a malformed "
                        "compatiblePackages value"
                    )
                if compat and pkg_name not in pkg_names:
                    continue
                if name.casefold() in seen_names:
                    raise ValueError(
                        f"patches-list.json lists patch {name!r} more than "
                        "once for this package"
                    )
                seen_names.add(name.casefold())
                # Patch options configure a selected patch; they do not select it.
                # Only force_enable may opt a non-default patch into the build.
                if not use and name not in force_enable_set:
                    continue
                if name.lower() in disable_set:
                    continue
                enables.extend([enable_flag, name])
            
            # HQ-H-09: a force_enable patch that is missing from the
            # bundle, or was filtered out by compatiblePackages, must
            # FAIL the build -- an explicitly requested feature must
            # never be silently dropped from a "successful" APK.
            enabled_names = {enables[i+1] for i in range(0, len(enables), 2)}
            missing_forced = [
                fe
                for fe in sorted(force_enable_set)
                if fe not in enabled_names and fe.lower() not in disable_set
            ]
            if missing_forced:
                raise BuildFailure(
                    "PATCH_SELECTION_FAILED",
                    "force_enable patch(es) not available in "
                    "patches-list.json for this package (missing or "
                    "filtered by compatiblePackages): "
                    + ", ".join(missing_forced),
                )

            # PDCA P-34: on the patches-list.json route an empty
            # selection is never legitimate (batch-0 confirmed all 6
            # current legs select patches; bundle-default selection
            # is the separate no-patches-list route below).  Returning
            # ([], disables) here would silently switch this leg to
            # the CLI's bundle-default selection -- every default
            # patch applied -- when the bundle's package spelling or
            # defaults drift.  Fail instead.
            if not enables:
                raise BuildFailure(
                    "PATCH_SELECTION_FAILED",
                    "patches-list.json selected no patches for "
                    f"{app_name} ({pkg_name}); refusing to fall back "
                    "to bundle-default patch selection",
                )

            # disable はバンドル内に実在する use=true パッチのみ意味を持つ
            # use=false パッチは最初から除外されるので disable 不要
            enables, disables = _resolve_patch_flags(
                [enables[i + 1] for i in range(0, len(enables), 2)],
                list(patch_config.disable),
                enable_flag,
                disable_flag,
            )
            if not enables:
                # P-34, after resolution: a config disable that
                # cancels every selected patch must not silently
                # widen the selection to bundle defaults.
                raise BuildFailure(
                    "PATCH_SELECTION_FAILED",
                    "config disable cancels every patch selected "
                    f"from patches-list.json for {app_name}; "
                    "refusing to fall back to bundle-default "
                    "patch selection",
                )

            logging.info(
                "📋 Dynamic patch selection from patches-list.json: %d enable(s), %d disable(s)",
                len(enables) // 2, len(disables) // 2,
            )
            return enables, disables

        except BuildFailure:
            raise
        except Exception as e:
            # HQ-M-09: a corrupt patches-list.json must fail loud.
            # Falling back to the txt allowlist / bundle defaults
            # silently changed the patch selection and shipped an APK
            # whose enabled/disabled set was never requested.
            raise BuildFailure(
                "PATCH_SELECTION_FAILED",
                f"patches-list.json is corrupt and cannot be parsed: {e}",
            ) from e

    # A force_enable list is also the explicit allowlist when a release does
    # not ship patches-list.json. This keeps non-default requested patches from
    # being silently ignored and activates the CLI's exclusive mode.
    if patch_config.force_enable:
        enables, disables = _resolve_patch_flags(
            list(patch_config.force_enable),
            list(patch_config.disable),
            enable_flag,
            disable_flag,
        )
        if not enables:
            raise BuildFailure(
                "PATCH_SELECTION_FAILED",
                "config disable cancels every force_enable patch "
                f"for {app_name}; refusing to fall back to "
                "bundle-default patch selection",
            )
        logging.info(
            "📋 Explicit patch selection from force_enable: %d enable(s), "
            "%d disable(s)",
            len(enables) // 2,
            len(disables) // 2,
        )
        return enables, disables

    # フォールバック: patches/<app>-<source>.txt
    patches_txt = Path("patches") / f"{app_name}-{source}.txt"
    if not patches_txt.exists():
        # Bundle-default selection must still honour an explicit
        # config disable. Run 53078867689 (2027-01-01): zalo/kazexor
        # had "Inbox Privacy Declutter & Compact Layout" disabled in
        # my-patch-config.json, but this route returned ([], []), so
        # the CLI applied all 76 default patches and the same patch
        # failed again. A disable-only invocation (-d without -e)
        # keeps the bundle defaults minus the disabled patches.
        _, disables = _resolve_patch_flags(
            [], list(patch_config.disable), enable_flag, disable_flag
        )
        _reject_disable_only_on_non_morphe(cli_ver, [], disables, app_name)
        logging.info(
            "ℹ️  No explicit patch allowlist for %s; using patch bundle "
            "defaults with %d disable(s)",
            patches_txt,
            len(disables) // 2,
        )
        return [], disables

    enable_names: list[str] = []
    disable_names: list[str] = []
    for raw_line in patches_txt.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("+"):
            enable_names.append(line[1:].strip())
        elif line.startswith("-"):
            disable_names.append(line[1:].strip())

    # Same rule as the bundle-default route: a config disable must
    # not be silently dropped just because a txt allowlist exists,
    # and it wins over a txt "+" line for the same patch.
    enables_fb, disables_fb = _resolve_patch_flags(
        enable_names,
        disable_names + list(patch_config.disable),
        enable_flag,
        disable_flag,
    )
    if enable_names and not enables_fb:
        raise BuildFailure(
            "PATCH_SELECTION_FAILED",
            "disable entries cancel every patch enabled in "
            f"{patches_txt.name} for {app_name}; refusing to "
            "fall back to bundle-default patch selection",
        )
    _reject_disable_only_on_non_morphe(
        cli_ver, enables_fb, disables_fb, app_name
    )

    logging.info(
        "📋 Patch selection from %s (fallback): %d enable(s), %d disable(s)",
        patches_txt.name, len(enables_fb) // 2, len(disables_fb) // 2,
    )
    return enables_fb, disables_fb


def _build_option_flags(options: list[PatchOption], cli_ver: str) -> list[str]:
    """
    Convert PatchOption objects into CLI --options=key=value flags.

    Supported by both Morphe CLI and ReVanced CLI v4/v5+.
    Enhancify passes --options= regardless of patch system (mpp or jar),
    so we do the same here — no source-based suppression.

    null values are skipped (value=None means "use CLI default").
    Array values generate one --options flag per element.
    """
    if not options:
        return []

    if cli_ver == "legacy":
        logging.warning(
            "⚠️  %d option(s) defined in my-patch-config.json, but legacy CLI "
            "may not support --options flags — passing them anyway.",
            len(options),
        )

    flags: list[str] = []
    for opt in options:
        v = opt.value
        if v is None:
            # null = CLIデフォルトに委ねる → スキップ
            logging.debug("Skipping null option: [%s] %s", opt.patch, opt.key)
            continue
        if isinstance(v, list):
            for item in v:
                flags.append(f"--options={opt.key}={item}")
        elif isinstance(v, bool):
            flags.append(f"--options={opt.key}={'true' if v else 'false'}")
        else:
            flags.append(f"--options={opt.key}={v}")

    logging.info("🔩 Option flags (%d): %s", len(flags), flags)
    return flags


def _selected_patch_options(
    options: list[PatchOption], enables: list[str]
) -> list[PatchOption]:
    """Return options only for patches selected by the current patch flags.

    Morphe's options-file format contains an ``enabled`` field. Passing an
    option for a patch that was intentionally excluded from ``enables`` would
    therefore select that patch again as a side effect. When explicit enable
    flags are available, keep patch selection and patch configuration separate.

    An empty ``enables`` list means the caller is relying on bundle defaults and
    no explicit selected-patch set is available, so preserve the configured
    options in that fallback mode.
    """
    if not enables:
        return list(options)

    selected = {
        enables[index + 1]
        for index in range(0, len(enables), 2)
        if index + 1 < len(enables)
    }
    filtered = [option for option in options if option.patch in selected]
    ignored = sorted({option.patch for option in options if option.patch not in selected})
    if ignored:
        logging.info(
            "Ignoring options for unselected patch(es): %s",
            ", ".join(ignored),
        )
    return filtered


# ---------------------------------------------------------------------------
# Patching
# ---------------------------------------------------------------------------

# Match the stable English event text rather than java.util.logging's localized
# severity label. The prefix is "INFO"/"SEVERE" on Actions, but is translated
# when a build is reproduced under another system locale.
_FAILED_PATCH_RE = re.compile(r"\bFAILED:\s*(?P<name>.+?)\s*$", re.IGNORECASE)
# Morphe CLI (java.util.logging) reports patch failures at SEVERE level;
# some failure lines carry no FAILED:/PatchException keyword at all, so the
# raw SEVERE text is the only evidence and must not be dropped.
_SEVERE_RE = re.compile(r"\bSEVERE:\s*(?P<msg>.+?)\s*$")
_APPLYING_PATCHES_RE = re.compile(
    r"\bApplying\s+(?P<count>\d+)\s+patches?\.\.\.", re.IGNORECASE
)
_APPLIED_PATCH_RE = re.compile(r"\bApplied:\s*(?P<name>.+?)\s*$", re.IGNORECASE)
_FINGERPRINT_FAILURE_RE = re.compile(
    r"PatchException:\s+Failed to match the fingerprint", re.IGNORECASE
)
_MISSING_PATCH_FILE_RE = re.compile(
    r"(?:^|[\\/])apk[\\/]root[\\/](?P<path>[^\r\n(]+?)\s+"
    r"\(No such file or directory\)",
    re.IGNORECASE,
)
_MISSING_PATCH_LIB_RE = re.compile(
    r"\b(?:No\s+)?(?P<path>lib/(?:<abi>|[^/\s]+)/[^\s()]+?\.so)\s+"
    r"(?:not\s+)?found\b",
    re.IGNORECASE,
)


class PatchFailureParser:
    """Extract actual patch outcomes from CLI output."""

    def __init__(self) -> None:
        self.failed_patches: list[str] = []
        self.applied_patches: list[str] = []
        self.applying_count: int | None = None
        self._fingerprint_failure_seen = False
        self._last_failed_patch: str | None = None
        self.missing_paths_by_patch: dict[str, set[str]] = {}
        self.fingerprint_failures: set[str] = set()
        self.failure_details: dict[str, str] = {}
        self.severe_errors: list[str] = []

    def __call__(self, line: str) -> None:
        applying_match = _APPLYING_PATCHES_RE.search(line)
        if applying_match:
            self.applying_count = int(applying_match.group("count"))

        applied_match = _APPLIED_PATCH_RE.search(line)
        if applied_match:
            name = applied_match.group("name").strip()
            if name and name not in self.applied_patches:
                self.applied_patches.append(name)
            self._last_failed_patch = None

        failed_match = _FAILED_PATCH_RE.search(line)
        if failed_match:
            name = failed_match.group("name").strip()
            if name and name not in self.failed_patches:
                self.failed_patches.append(name)
            self._last_failed_patch = name or None
        missing_match = _MISSING_PATCH_FILE_RE.search(line)
        if missing_match is None:
            missing_match = _MISSING_PATCH_LIB_RE.search(line)
        if missing_match and self._last_failed_patch:
            path = missing_match.group("path").strip().replace("\\", "/")
            if path:
                self.missing_paths_by_patch.setdefault(
                    self._last_failed_patch, set()
                ).add(path)
        if _FINGERPRINT_FAILURE_RE.search(line):
            self._fingerprint_failure_seen = True
            if self._last_failed_patch:
                self.fingerprint_failures.add(self._last_failed_patch)

        severe_match = _SEVERE_RE.search(line)
        if severe_match:
            message = severe_match.group("msg").strip()
            if message and message not in self.severe_errors:
                self.severe_errors.append(message)
                if self._last_failed_patch:
                    self.failure_details.setdefault(
                        self._last_failed_patch, message
                    )

    def result(self) -> list[str]:
        if self.severe_errors and not self.failed_patches:
            self.failure_details.setdefault("Unknown", self.severe_errors[0])
            return ["Unknown"]
        if self._fingerprint_failure_seen and not self.failed_patches:
            return ["Unknown"]
        return list(self.failed_patches)

    def applied_result(self) -> list[str]:
        return list(self.applied_patches)

    def adopt_result(self, result: "PatchResult") -> None:
        """Replace log-derived outcomes with the CLI's own structured result.

        ``--result-file`` is authoritative: it names every applied and failed
        patch and carries the full exception of each failure, independent of how
        a given CLI release formats its log lines.
        """
        self.applied_patches = list(result.applied)
        self.failed_patches = list(result.failed)
        self.failure_details = dict(result.failed)


@dataclass
class PatchResult:
    """Parsed ``patch --result-file`` JSON."""

    success: bool
    applied: list[str]
    failed: dict[str, str]  # patch name -> exception text
    failed_steps: list[str]
    # The CLI's own success flag, before local derivation. ``success``
    # above folds in failed patches/steps; ``reported_success`` keeps
    # the raw verdict so a CLI failure with no individually failed
    # patch (e.g. a failed REBUILDING step) is not silently dropped by
    # consumers that only carry patch names.
    reported_success: bool = True


def _read_patch_result(path: Path) -> "PatchResult | None":
    """Parse the CLI result file; ``None`` when absent or unusable."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    applied: list[str] = []
    for entry in data.get("appliedPatches") or []:
        if isinstance(entry, str):
            name = entry
        elif isinstance(entry, dict):
            name = str(entry.get("name") or "")
        else:
            continue
        if name:
            applied.append(name)
    failed: dict[str, str] = {}
    for entry in data.get("failedPatches") or []:
        if isinstance(entry, dict) and entry.get("name"):
            failed[str(entry["name"])] = str(entry.get("error") or "")
        elif isinstance(entry, str):
            failed[entry] = ""
    step_results = data.get("stepResults") or data.get("patchingSteps") or []
    failed_steps = [
        str(step.get("step"))
        for step in step_results
        if isinstance(step, dict) and step.get("success") is False
    ]
    # Distinguish "absent" from "false": the result schema is not
    # stable across CLI variants (this parser already tolerates
    # several), and a variant that omits the top-level ``success``
    # field must not turn an otherwise clean run into a failure. When
    # the key is absent the derived signals (failed patches/steps)
    # are authoritative; when it is present its verdict is kept raw.
    raw_success = data.get("success")
    reported_success = True if raw_success is None else bool(raw_success)
    return PatchResult(
        success=reported_success and not failed and not failed_steps,
        applied=applied,
        failed=failed,
        failed_steps=failed_steps,
        reported_success=reported_success,
    )


def _first_error_line(error: str) -> str:
    for line in error.splitlines():
        line = line.strip()
        if line and not line.startswith("at "):
            return line[:240]
    return ""


def _silently_skipped_patches(
    selected_patches: list[str] | None,
    applied_patches: list[str],
    failed_patches: list[str],
    disabled_patches: list[str] | None = None,
) -> list[str]:
    """Selected patches the CLI neither applied nor reported failed.

    The CLI prunes some selected patches without a failure report
    (version check, dependency pruning -- e.g. Morphe's "Gemini
    support for Android Auto" on YouTube Music, 2026-12-22).  These
    are exclusions to record with a reason, not silent successes and
    not whole-build failures, unless the patch was required or
    explicitly requested.
    """
    applied_lower = {name.casefold() for name in applied_patches}
    failed_lower = {name.casefold() for name in failed_patches}
    disabled_lower = {name.casefold() for name in disabled_patches or []}
    return [
        name
        for name in dict.fromkeys(selected_patches or [])
        if name.casefold() not in applied_lower
        and name.casefold() not in failed_lower
        and name.casefold() not in disabled_lower
    ]


def _semantic_patch_failure(
    failed_patches: list[str],
    required_patches: list[str],
    applied_patches: list[str],
    applying_count: int | None,
    failure_details: dict[str, str] | None = None,
    selected_patches: list[str] | None = None,
    disabled_patches: list[str] | None = None,
    requested_patches: list[str] | None = None,
) -> tuple[str, str, list[str]] | None:
    """Return a hard failure when CLI success does not mean full patch success."""

    # PDCA P-17: an explicitly disabled patch is a configuration
    # choice, not a failure -- even if a CLI release reports it as
    # failed (the report writer already filtered these names; the
    # success-path gate did not, so the build hard-failed before the
    # report classification could apply).  Filter here too, with the
    # same case-insensitive matching the CLI uses.
    disabled_lower = {name.casefold() for name in disabled_patches or []}
    if disabled_lower:
        failed_patches = [
            name
            for name in failed_patches
            if name.casefold() not in disabled_lower
        ]

    # The CLI matches patch names case-insensitively ("Save to watch
    # later" applied as "Save to Watch later"), so the gate must too;
    # exact-string comparison false-failed builds whose selected patch
    # had in fact applied under the bundle's capitalization.
    applied_lower = {name.casefold() for name in applied_patches}
    failed_lower = {name.casefold() for name in failed_patches}
    required_failures = [
        name for name in required_patches if name.casefold() not in applied_lower
    ]
    # A build that applied nothing is an unpatched APK, however the CLI exited
    # (for example when every patch was skipped by the version check).
    nothing_applied = not applied_patches
    # A selected patch the CLI neither applied nor reported failed was
    # silently skipped (version check, dependency pruning).  For a
    # dynamically selected patch that is an exclusion to record with a
    # reason (see _write_build_report), not a whole-build failure:
    # one inapplicable default patch must not drop the whole app
    # (YouTube Music / Morphe, 2026-12-22).  Required and explicitly
    # requested (force_enable) patches keep failing hard, so a needed
    # feature is never hidden behind a success.
    selected_missing = _silently_skipped_patches(
        selected_patches, applied_patches, failed_patches, disabled_patches
    )
    must_apply_lower = {
        name.casefold()
        for name in list(required_patches) + list(requested_patches or [])
    }
    missing_must_apply = [
        name for name in selected_missing if name.casefold() in must_apply_lower
    ]
    # The announced count may include the skipped/failed patches or
    # may already exclude them; either way a difference explained by
    # recorded outcomes is not a mismatch.  Only an unexplained
    # difference means outcomes were lost.
    count_mismatch = applying_count is not None and applying_count not in (
        len(applied_patches),
        len(applied_patches) + len(selected_missing),
        len(applied_patches) + len(selected_missing) + len(failed_patches),
        len(applied_patches) + len(failed_patches),
    )
    if (
        not failed_patches
        and not required_failures
        and not count_mismatch
        and not nothing_applied
        and not missing_must_apply
    ):
        return None

    details: list[str] = []
    if failed_patches:
        reasons = []
        for name in failed_patches:
            reason = _first_error_line((failure_details or {}).get(name, ""))
            reasons.append(f"{name} ({reason})" if reason else name)
        details.append("CLI reported failed patches: " + ", ".join(reasons))
    if required_failures:
        details.append(
            "required patch was not applied: " + ", ".join(required_failures)
        )
    if count_mismatch:
        details.append(
            f"CLI announced {applying_count} patch(es) but reported "
            f"{len(applied_patches)} applied"
        )
    if nothing_applied and not failed_patches and not required_failures:
        details.append("no patch was applied to the APK")
    if missing_must_apply:
        details.append(
            "required/requested patch was neither applied nor reported "
            "failed (silently skipped): " + ", ".join(missing_must_apply)
        )
    category = (
        "REQUIRED_PATCH_FAILED" if required_failures else "PATCH_APPLY_FAILED"
    )
    return category, "; ".join(details), required_failures


def _log_available_patches(cli: Path, bundle: Path) -> None:
    """Run list-patches and log the output for debugging. Never fatal."""
    try:
        output = utils.run_process(
            [
                "java",
                "-jar",
                str(cli),
                "list-patches",
                f"--patches={bundle}",
            ],
            capture=True, silent=True, check=False,
        )
        if output:
            logging.info("Available patches in %s:\n%s", bundle.name, output)
    except Exception as exc:
        logging.warning("Could not list patches: %s", exc)


def _build_java_args() -> list[str]:
    """Build JVM arguments for Morphe CLI patching.

    Mirrors Enhancify's buildJavaArgs() — tuned for G1GC which is the
    default on GitHub Actions runners (4 vCPU / 16 GB RAM).
    """
    import os
    cpu_cores = os.cpu_count() or 4
    conc_gc_threads = max(2, cpu_cores // 4)

    return [
        "-Djava.awt.headless=true",
        "-Xmx6g",
        "-Xms3g",
        "-Dfile.encoding=UTF-8",
        "-XX:-UsePerfData",
        "-XX:+UseG1GC",
        "-XX:MaxGCPauseMillis=150",
        "-XX:G1HeapRegionSize=2m",
        "-XX:+UseStringDeduplication",
        "-XX:+ParallelRefProcEnabled",
        f"-XX:ConcGCThreads={conc_gc_threads}",
        f"-XX:ParallelGCThreads={cpu_cores}",
        "-XX:CICompilerCount=3",
        "-XX:+UseCompressedOops",
        "-XX:+OptimizeStringConcat",
        "-XX:+DisableExplicitGC",
        "-XX:+TieredCompilation",
        "-XX:ReservedCodeCacheSize=128m",
        "-XX:InitialCodeCacheSize=32m",
        "-XX:SoftRefLRUPolicyMSPerMB=50",
        "--add-opens=java.base/java.lang=ALL-UNNAMED",
        "--add-opens=java.base/java.util=ALL-UNNAMED",
        "--add-opens=java.base/java.io=ALL-UNNAMED",
    ]


def _patch_morphe(
    cli: Path,
    bundle: Path,
    input_apk: Path,
    output_apk: Path,
    enables: list[str],
    disables: list[str],
    option_flags: list[str],
    patch_options: "list[PatchOption] | None" = None,
    on_output: Callable[[str], None] | None = None,
    result_file: Path | None = None,
    temp_dir: Path | None = None,
    force: bool = True,
) -> None:
    """Patch using Morphe CLI.

    ``input_apk`` may be an ``.apk`` or a split bundle (``.apkm``/``.xapk``/
    ``.apks``); the CLI merges bundles itself.  All paths handed to the CLI are
    absolute: a relative bundle path is resolved against the CLI's scratch
    directory and fails with ``No such directory``.  ``result_file`` receives
    the CLI's structured outcome (``--result-file``), ``temp_dir`` isolates this
    run's scratch space (``--temporary-files-path``) and ``force`` maps to
    ``--force`` (skip the app-version compatibility check).

    v1.8.x flags:
      --patches=<file>        .mpp bundle path (old long form)
      -e / --enable           enable a patch by name
      -d / --disable          disable a patch by name
      -O / --options=         key=value patch options (free-standing)

    v1.9.0-dev.2+ BREAKING CHANGE (ArgGroup restructure):
      -p <file>               .mpp bundle path (new short form; --patches= removed)
      -e / -O / -d            are now NESTED inside the -p ArgGroup:
                                (-p file [(-O k=v)... (-e name | --ei idx)] [-d name]...)
      Consequence: --options= requires a preceding -e/--ei within the same -p block.
                   Passing only --options without -e causes:
                   "Missing required argument(s): (-e=<name> | --ei=<index>)"
                   (-d alone is accepted; see the disable-only note
                   below, proven by run 53082850062.)

    Strategy for v1.9.0-dev.2+:
      - If there are enables: pair each option_flag with the first -e, then
        add remaining enables/disables in the same -p block.
      - If there are NO enables but there ARE option_flags: use --options-file
        (write a temp JSON) so options can be passed without needing -e.
        Fallback: if neither enables nor option_flags, just -p -d works fine.
      - Disable-only (no enables, no options): proven on the real
        CLI by run 53082850062 (2027-01-01, zalo/kazexor): -d alone
        kept the bundle defaults minus the disabled patch (75
        applied, the disabled patch in the excluded breakdown,
        release 2027.01.01.1237).  The "Missing required
        argument(s)" failure above applies to --options without -e,
        not to -d alone; do not add a dummy -e for a disable.
    """
    _log_available_patches(cli, bundle)

    logging.info("enable_patches=%s  disable_patches=%s", enables, disables)
    if option_flags:
        logging.info("🔩 Morphe options: %s", option_flags)

    java_args = _build_java_args()

    # Detect CLI argument structure. v1.9.0+ uses a new nested ArgGroup where
    # -e is required alongside -O — this is a structural change, not just a
    # flag rename, so it's still checked via version number (see cli_compat).
    is_v19_plus = cli_compat.is_nested_arggroup_syntax(cli)

    # "--purge" was renamed to "--disable-purge" in a later morphe-cli release
    # (purging scratch files is now the default, so the flag was inverted).
    # Rather than guessing a version cutoff — which breaks again the next
    # time upstream renames something — ask the CLI itself via --help.
    purge_flag = ["--purge"] if cli_compat.supports_flag(cli, "patch", "--purge") else []
    # Current Morphe versions can emit an unsigned APK. The pipeline signs the
    # normalized final artifact itself, so avoid an earlier redundant signing
    # pass when the CLI supports this contract. Older CLIs remain compatible.
    unsigned_flag = (
        ["--unsigned"]
        if cli_compat.supports_flag(cli, "patch", "--unsigned")
        else []
    )
    # morphe-cli v2.5.0 removed the bytecode mode setting entirely, so the
    # previously unconditional --bytecode-mode=STRIP_FAST now aborts every
    # patch run with "Unknown option" (exit status 2). Probe it like the
    # other optional flags: pass it only when the CLI still advertises it.
    bytecode_flag = (
        ["--bytecode-mode=STRIP_FAST"]
        if cli_compat.supports_flag(cli, "patch", "--bytecode-mode")
        else []
    )

    # --exclusive is only meaningful when patches are explicitly enabled.
    exclusive = ["--exclusive"] if enables else []

    # Documented flags, used only when this CLI release advertises them.
    force_flag = ["--force"] if force else []
    result_flags = (
        ["--result-file", str(result_file.resolve())]
        if result_file is not None
        and cli_compat.supports_flag(cli, "patch", "--result-file")
        else []
    )
    temp_flags = (
        ["--temporary-files-path", str(temp_dir.resolve())]
        if temp_dir is not None
        and cli_compat.supports_flag(cli, "patch", "--temporary-files-path")
        else []
    )
    cli_path = str(cli.resolve())
    bundle_path = str(bundle.resolve())
    input_path = str(input_apk.resolve())
    output_path = str(output_apk.resolve())

    # When the CLI still offers it, --bytecode-mode=STRIP_FAST mirrors
    # Enhancify's SerialGC setting (STRIP_SAFE is its G1GC/ParallelGC one);
    # see bytecode_flag above for why it is probed instead of unconditional.

    if is_v19_plus:
        # v1.9.0-dev.2+: use --options-file (JSON) for options.
        #
        # --options=key=val with -e PatchName works in picocli's ArgGroup only
        # when ALL options for that patch appear between consecutive -e flags.
        # The --options-file approach is the official method: morphe-cli reads
        # it per patch name, so options are always correctly attributed.
        #
        # JSON format (PatchBundle array, same as `options-create` output):
        # [{"meta": {"source": "bundle.mpp"},
        #   "patches": {"PatchName": {"enabled": true, "options": {"key": value}}}}]

        import tempfile as _tempfile, json as _json

        options_file_args: list[str] = []
        tmp_options_path: str | None = None

        if patch_options:
            patches_dict: dict[str, dict] = {}
            for opt in patch_options:
                if opt.value is None:
                    continue
                pname = opt.patch
                if pname not in patches_dict:
                    patches_dict[pname] = {"enabled": True, "options": {}}
                v = opt.value
                if isinstance(v, bool):
                    patches_dict[pname]["options"][opt.key] = v
                elif isinstance(v, list):
                    patches_dict[pname]["options"][opt.key] = v
                elif isinstance(v, int) or isinstance(v, float):
                    patches_dict[pname]["options"][opt.key] = v
                else:
                    patches_dict[pname]["options"][opt.key] = str(v)

            if patches_dict:
                options_json = [{"meta": {"source": bundle.name}, "patches": patches_dict}]
                tmp = _tempfile.NamedTemporaryFile(
                    mode="w", suffix=".json", delete=False, encoding="utf-8"
                )
                _json.dump(options_json, tmp, ensure_ascii=False)
                tmp.flush()
                tmp.close()
                tmp_options_path = tmp.name
                options_file_args = ["--options-file", tmp_options_path]
                logging.info("📄 options-file: %s (%d patches)", tmp_options_path, len(patches_dict))

        cmd = [
            "java", *java_args,
            "-jar", cli_path,
            "patch",
            *force_flag,
            "--continue-on-error",
            *unsigned_flag,
            *purge_flag,
            *result_flags,
            *temp_flags,
            "-p", bundle_path,
            f"--out={output_path}",
            *bytecode_flag,
            *exclusive,
            *options_file_args,
            *enables,
            *disables,
            input_path,
        ]

    else:
        # v1.8.x legacy syntax
        # --options=key=value must appear immediately after the -e PatchName it belongs to.
        # Build a per-patch option lookup so we can interleave correctly.
        patch_opts_map: dict[str, list[str]] = {}
        if patch_options:
            for opt in patch_options:
                if opt.value is None:
                    continue
                v = opt.value
                if isinstance(v, list):
                    flags = [f"--options={opt.key}={item}" for item in v]
                elif isinstance(v, bool):
                    flags = [f"--options={opt.key}={'true' if v else 'false'}"]
                else:
                    flags = [f"--options={opt.key}={v}"]
                patch_opts_map.setdefault(opt.patch, []).extend(flags)

        # Rebuild enables list interleaved with per-patch options.
        # enables is a flat list like ["-e", "Patch A", "-e", "Patch B", ...]
        interleaved_enables: list[str] = []
        i = 0
        while i < len(enables):
            flag = enables[i]
            interleaved_enables.append(flag)
            if flag == "-e" and i + 1 < len(enables):
                patch_name = enables[i + 1]
                interleaved_enables.append(patch_name)
                interleaved_enables.extend(patch_opts_map.pop(patch_name, []))
                i += 2
            else:
                i += 1
        # Any options whose patch name didn't match an -e (shouldn't happen, but safe fallback)
        leftover_opts: list[str] = []
        for flags in patch_opts_map.values():
            leftover_opts.extend(flags)

        cmd = [
            "java", *java_args,
            "-jar", cli_path,
            "patch",
            *force_flag,
            *unsigned_flag,
            *purge_flag,
            *result_flags,
            *temp_flags,
            f"--patches={bundle_path}",
            f"--out={output_path}",
            *bytecode_flag,
            *exclusive,
            *disables,
            *interleaved_enables,
            *leftover_opts,
            input_path,
        ]
    logging.info("Running: %s", " ".join(cmd))
    utils.run_process(cmd, stream=True, on_output=on_output)


def _patch_revanced(
    cli: Path,
    bundle: Path,
    input_apk: Path,
    output_apk: Path,
    enables: list[str],
    disables: list[str],
    option_flags: list[str],
    cli_ver: str = "v5plus",
    on_output: Callable[[str], None] | None = None,
) -> None:
    """
    Patch using ReVanced CLI v4 or v5+.

    v4.x: patch -b <bundle> [--exclusive] [-i "Name"] [-e "Name"] [--options=k=v] --out <out> <input>
    v5+:  patch -p <bundle> [--exclusive] [-e "Name"] [-d "Name"] [--options=k=v] --out <out> <input>
          (-p = --patches  ※ v5で -b から -p にリネームされた)
    """
    _log_available_patches(cli, bundle)
    logging.info("enable_patches=%s  disable_patches=%s", enables, disables)
    if option_flags:
        logging.info("option_flags=%s", option_flags)

    exclusive    = ["--exclusive"] if enables else []
    bundle_flag  = "-b" if cli_ver == "v4" else "-p"

    cmd = [
        "java", "-jar", str(cli),
        "patch",
        "--continue-on-error",
        bundle_flag, str(bundle),
        "--out", str(output_apk),
        *exclusive,
        *disables,
        *enables,
        *option_flags,
        str(input_apk),
    ]
    logging.info("Running: %s", " ".join(cmd))
    utils.run_process(cmd, stream=True, on_output=on_output)


def _patch_reseam(
    cli: Path,
    bundle: Path,
    input_apk: Path,
    output_apk: Path,
    enables: list[str],
    disables: list[str],
    patch_options: "list[PatchOption]",
    app_name: str,
    source: str,
    on_output: Callable[[str], None] | None = None,
) -> None:
    """Patch using the Reseam CLI (anddea .reseam bundle).

    Selection is explicit: ``--preset none`` plus one ``--enable``
    per selected patch (full ``<bundle>/<id>`` reference, so a name
    shared across apps can never select the wrong patch); config
    disables stay disabled by omission and are also passed as
    ``--disable``.  No ``--leave-out-failed``: any selected patch
    failing exits nonzero and writes nothing (fail-closed).
    Options are mapped through src.reseam_index (renames applied,
    known removals excluded with a logged reason, anything else
    unmapped fails the build).  The CLI signs its output with a
    throwaway ECDSA key beside the output; that key is deleted
    here and the pipeline re-signs with the repository public
    keystore, so existing installs update in place.
    """
    from src import reseam_index

    package = providers.configured_package(app_name)
    index_path = bundle.parent / "patches.json"
    if not index_path.is_file():
        index_path = Path("tools") / source / "patches.json"
    index = reseam_index.parse_index(
        json.loads(index_path.read_text(encoding="utf-8")),
        expected_public_key=reseam_index.ANDDEA_BUNDLE_PUBLIC_KEY,
    )
    release = reseam_index.latest_stable_release(index)
    bundle_name = str((index.get("bundle") or {}).get("name") or "rvx-patches")

    def _ref(name: str) -> str:
        matches = [
            patch for patch in release.get("patches") or []
            if patch.get("name") == name
            and (
                (patch.get("compatibility") or {}).get("kind") == "universal"
                or any(
                    entry.get("package") == package
                    for entry in (
                        (patch.get("compatibility") or {}).get("packages")
                        or []
                    )
                )
            )
        ]
        if len(matches) != 1:
            raise BuildFailure(
                "PATCH_SELECTION_FAILED",
                f"Reseam patch {name!r} resolves to {len(matches)} "
                f"patches for {package}; refusing to guess",
            )
        return f"{bundle_name}/{matches[0]['id']}"

    enable_names = [enables[i + 1] for i in range(0, len(enables), 2)]
    disable_names = [disables[i + 1] for i in range(0, len(disables), 2)]
    if not enable_names:
        raise BuildFailure(
            "PATCH_SELECTION_FAILED",
            "Reseam selection is empty; refusing to ship an unpatched APK",
        )

    mapped = reseam_index.map_options(
        [
            {"patch": o.patch, "key": o.key, "value": o.value}
            for o in patch_options
        ],
        release,
        package,
    )
    option_flags: list[str] = []
    for option in mapped["mapped"]:
        value = option["value"]
        if value is None:
            continue
        if option["key"] == "customIcon" and isinstance(value, str):
            value = str(Path(value).resolve())
        values = value if isinstance(value, list) else [value]
        for item in values:
            encoded = (
                "true" if item is True else
                "false" if item is False else str(item)
            )
            option_flags.extend([
                "--option",
                f"{option['patch']}.{option['key']}={encoded}",
            ])
    for option in mapped["unmapped"]:
        reason = reseam_index.OPTION_EXCLUSIONS.get(
            (option["patch"], option["key"])
        )
        if reason is None:
            raise BuildFailure(
                "PATCH_SELECTION_FAILED",
                f"configured option {option['patch']}.{option['key']} "
                "does not exist in the Reseam bundle and has no "
                "recorded exclusion; refusing to drop it silently",
            )
        logging.warning(
            "Reseam option excluded: %s.%s (%s)",
            option["patch"], option["key"], reason,
        )

    try:
        disable_refs, excluded_disables = reseam_index.partition_disables(
            disable_names, release, package, bundle_name
        )
    except reseam_index.ReseamIndexError as error:
        raise BuildFailure("PATCH_SELECTION_FAILED", str(error)) from error
    for name in excluded_disables:
        logging.warning(
            "Reseam disable excluded: %s (not in the bundle for %s; "
            "already off under --preset none)",
            name, package,
        )

    cli.chmod(0o755)
    cmd = [
        str(cli.resolve()), "patch", str(input_apk.resolve()),
        "--bundle", str(bundle.resolve()),
        "--trust", reseam_index.ANDDEA_BUNDLE_PUBLIC_KEY,
        "--preset", "none",
        *[flag for name in enable_names
          for flag in ("--enable", _ref(name))],
        *[flag for ref in disable_refs
          for flag in ("--disable", ref)],
        *option_flags,
        "--output", str(output_apk.resolve()),
    ]
    logging.info(
        "Reseam patching: %d enable(s), %d disable(s), %d option(s)",
        len(enable_names), len(disable_refs), len(option_flags) // 2,
    )
    logging.info("Running: %s", " ".join(cmd))
    try:
        utils.run_process(cmd, stream=True, on_output=on_output)
    finally:
        # Throwaway ECDSA signing key the CLI created beside the
        # output; the pipeline re-signs with the public keystore.
        for suffix in (".pk8", ".der"):
            output_apk.with_suffix(suffix).unlink(missing_ok=True)
    if on_output is not None:
        # CLI contract: exit 0 without --leave-out-failed means
        # every selected patch applied (a failure writes nothing).
        for name in enable_names:
            on_output(f"Applied: {name}")


def _patch_legacy(
    cli: Path,
    bundle: Path,
    input_apk: Path,
    output_apk: Path,
    enables: list[str],
    disables: list[str],
    option_flags: list[str],
    on_output: Callable[[str], None] | None = None,
) -> None:
    """Patch using ReVanced CLI v3 (legacy *-all.jar without version number)."""
    if option_flags:
        logging.warning(
            "⚠️  Legacy ReVanced CLI may not support --options flags; "
            "they will be passed anyway: %s",
            option_flags,
        )
    cmd = [
        "java", "-jar", str(cli),
        "patch", "--patches", str(bundle),
        "--continue-on-error",
        "--out", str(output_apk),
        *disables, *enables,
        *option_flags,
        str(input_apk),
    ]
    logging.info("Running: %s", " ".join(cmd))
    utils.run_process(cmd, stream=True, on_output=on_output)


# ---------------------------------------------------------------------------
# APK helpers
# ---------------------------------------------------------------------------

# Split-APK bundles are handed to the Morphe CLI untouched: the CLI merges the
# modules itself before patching (documented behaviour of
# ``morphe patch <app.apkm|.xapk|.apks>``).  The repository therefore neither
# extracts a base split nor merges modules with a third-party tool.
BUNDLE_SUFFIXES = (".apkm", ".xapk", ".apks")


def _prepare_bundle_input(bundle: Path) -> Path:
    """Return an absolute path to *bundle* with a suffix the CLI recognises.

    The CLI detects bundles by extension.  Providers can hand us other suffixes
    (or none); such files are linked under ``.apks`` after confirming that the
    archive really contains APK modules.
    """
    resolved = bundle.resolve()
    if resolved.suffix.casefold() in BUNDLE_SUFFIXES:
        return resolved
    try:
        with zipfile.ZipFile(resolved) as archive:
            has_modules = any(
                name.casefold().endswith(".apk") and not name.endswith("/")
                for name in archive.namelist()
            )
    except zipfile.BadZipFile as error:
        raise BuildFailure(
            "APK_VALIDATION_FAILED",
            f"split container is not a readable ZIP archive: {bundle}",
        ) from error
    if not has_modules:
        raise BuildFailure(
            "APK_VALIDATION_FAILED",
            f"split container contains no APK modules: {bundle}",
        )
    target = resolved.with_name(f".{resolved.stem}-bundle.apks")
    target.unlink(missing_ok=True)
    try:
        os.link(resolved, target)
    except OSError:
        shutil.copy2(resolved, target)
    return target


def _merge_bundle_with_apkeditor(bundle: Path, app_name: str, arch: str) -> Path:
    """Merge a split bundle into one APK for CLIs that cannot read bundles.

    Delegates to the browser-path merge helper, which validates module
    integrity (``-validate-modules``), checks the process exit code
    explicitly, and structurally validates the output. The previous
    local invocation did none of that: a merge that dropped modules
    still "succeeded" here and only failed much later -- or shipped.
    """
    from src import browser_fallback

    logging.info("Merging split bundle with APKEditor before patching…")
    merged = Path(f".build-merged-{_safe_artifact_part(app_name)}-{arch}.apk").resolve()
    merged.unlink(missing_ok=True)
    try:
        browser_fallback.merge_apk_bundle(bundle, merged)
    except Exception as error:
        merged.unlink(missing_ok=True)
        raise BuildFailure(
            "APK_VALIDATION_FAILED",
            f"APKEditor merge failed: {type(error).__name__}: {error}",
        ) from error
    return merged


def _needs_force(
    package: str,
    cli: Path,
    bundle: Path,
    version: str | None,
    is_morphe: bool,
) -> bool:
    """Whether ``--force`` is required for ``version``.

    ``False`` when the bundle declares the version as supported or declares no
    version restriction at all (universal patches).  ``True`` only when the
    version is positively known to be outside the declared list.

    Fail-closed (RC-C C-A1/C-A2): when the declaration cannot be read, or no
    version is known, do NOT force — without ``--force`` the CLI runs its own
    version-compatibility check and rejects unsupported apps itself, whereas
    ``--force`` silently disabled that check for every affected build.
    """
    if not is_morphe or not version:
        return False
    try:
        candidates = utils.get_supported_version_candidates(package, str(cli), str(bundle))
    except Exception as error:
        logging.error(
            "Cannot read supported versions (%s); leaving the CLI version "
            "check enabled instead of forcing",
            error,
        )
        return False
    if not candidates:
        return False
    wanted = canonical_version(version)
    supported = {candidate.canonical for candidate in candidates}
    if wanted in supported or version in supported:
        return False
    logging.warning(
        "Version %s is not declared as supported (%s); patching with --force",
        version,
        ", ".join(sorted(supported)),
    )
    return True


def _discard_patch_inputs(split_bundle: Path | None, input_apk: Path) -> None:
    """Remove the intermediate files created for patching (never the originals
    staged for scanning, which live elsewhere)."""
    for path in {input_apk, split_bundle}:
        if path is not None:
            path.unlink(missing_ok=True)


def _strip_libs(apk: Path, arch: str) -> None:
    """Normalize the patched ZIP and remove libraries outside *arch*."""
    kept_abis: dict[str, set[str]] = {
        # "universal" artifacts support every ARM generation while omitting
        # desktop/emulator and obsolete MIPS libraries.
        "universal": {"arm64-v8a", "armeabi-v7a", "armeabi"},
        "arm64-v8a": {"arm64-v8a"},
        "armeabi-v7a": {"armeabi-v7a", "armeabi"},
    }
    allowed = kept_abis.get(arch)
    if allowed is None:
        # An unknown arch here means the build believes it filtered
        # libraries for a target it does not know; silently returning
        # shipped the unfiltered APK under that arch's name.
        raise BuildFailure(
            "APK_VALIDATION_FAILED", f"unknown architecture for library filtering: {arch!r}"
        )

    temporary = apk.with_name(f".{apk.name}.architecture-filter.tmp")
    temporary.unlink(missing_ok=True)
    try:
        with zipfile.ZipFile(apk) as source:
            entries = source.infolist()
            removed = [
                info.filename
                for info in entries
                if (
                    info.filename.startswith("lib/")
                    and len(info.filename.split("/", 2)) >= 3
                    and info.filename.split("/", 2)[1] not in allowed
                )
            ]
            with zipfile.ZipFile(temporary, "w", allowZip64=True) as target:
                for info in entries:
                    if info.filename in removed:
                        continue
                    target.writestr(info, source.read(info.filename))
        temporary.replace(apk)
        if removed:
            logging.info("Removed %d non-target native libraries", len(removed))
        else:
            logging.info("Normalized patched APK ZIP headers")
    finally:
        temporary.unlink(missing_ok=True)


_PUBLIC_KEYSTORE_CERT_SHA256: str | None = None
_PUBLIC_KEYSTORE_CERT_RESOLVED = False


def _public_keystore_cert_sha256() -> str | None:
    """SHA-256 digest of the public keystore's signing certificate.

    Read from the keystore itself with keytool (which ships with the
    same JDK apksigner runs on), never hardcoded: if the keystore is
    ever replaced, the post-sign check follows it. Returns None when
    keytool is unavailable, in which case only ``apksigner verify``
    can run.
    """
    global _PUBLIC_KEYSTORE_CERT_SHA256, _PUBLIC_KEYSTORE_CERT_RESOLVED
    if _PUBLIC_KEYSTORE_CERT_RESOLVED:
        return _PUBLIC_KEYSTORE_CERT_SHA256
    _PUBLIC_KEYSTORE_CERT_RESOLVED = True
    keytool = shutil.which("keytool")
    if not keytool:
        return None
    try:
        result = subprocess.run(
            [
                keytool, "-list", "-v",
                "-keystore", "keystore/public.jks",
                "-alias", "public",
                "-storepass", "public",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    match = re.search(r"SHA256:\s*([0-9A-Fa-f:]+)", result.stdout or "")
    if match:
        _PUBLIC_KEYSTORE_CERT_SHA256 = match.group(1).replace(":", "").lower()
    return _PUBLIC_KEYSTORE_CERT_SHA256


def _verify_signed_output(signed: Path) -> None:
    """Audit B-07: verify the signature immediately after signing.

    A broken signature or a signature from the wrong key previously
    sailed through structural validation and only failed on users'
    devices at install time. ``apksigner verify`` must pass, and the
    signer certificate must be the public keystore's own certificate.
    """
    apksigner = utils.find_apksigner()
    if not apksigner:
        raise BuildFailure(
            "APK_VALIDATION_FAILED", "apksigner not found for post-sign verification"
        )
    try:
        utils.run_process(
            [str(apksigner), "verify", "--verbose", str(signed)], stream=True
        )
    except Exception as error:
        raise BuildFailure(
            "APK_VALIDATION_FAILED",
            f"apksigner verify failed for signed APK {signed}: {error}",
        ) from error
    expected = _public_keystore_cert_sha256()
    if expected is None:
        logging.warning(
            "keytool unavailable; signed APK %s verified structurally "
            "but its signer certificate could not be compared to the "
            "public keystore",
            signed,
        )
        return
    try:
        apk_identity.verify_signing_cert(signed, expected)
    except apk_identity.ApkIdentityError as error:
        raise BuildFailure(
            "APK_VALIDATION_FAILED", f"signed APK signer mismatch: {error}"
        ) from error


def _sign_apk(unsigned: Path, signed: Path, app_name: str) -> None:
    """Sign an APK with apksigner. Retries with --min-sdk-version 21 on failure."""
    apksigner = utils.find_apksigner()
    if not apksigner:
        logging.error("❌ FATAL: apksigner not found.")
        exit(1)

    base_cmd = [
        str(apksigner), "sign", "--verbose",
        "--ks",            "keystore/public.jks",
        "--ks-pass",       "pass:public",
        "--key-pass",      "pass:public",
        "--ks-key-alias",  "public",
        "--in",  str(unsigned),
        "--out", str(signed),
    ]

    try:
        utils.run_process(base_cmd, stream=True)
    except Exception as exc:
        logging.warning("Signing attempt 1 failed (%s); retrying with --min-sdk-version 21…", exc)
        try:
            utils.run_process(base_cmd[:3] + ["--min-sdk-version", "21"] + base_cmd[3:], stream=True)
        except Exception as exc2:
            logging.error("❌ FATAL: Both signing attempts failed for '%s': %s", app_name, exc2)
            exit(1)
    # Verification failure is not a signing failure: retrying with a
    # different min-sdk cannot fix a bad signature, so verify once,
    # after a sign attempt has succeeded.
    _verify_signed_output(signed)


def _align_apk(apk: Path) -> None:
    """Restore Android ZIP alignment after APK mutations and verify 16 KB support."""
    zipalign = utils.find_zipalign()
    if not zipalign:
        raise BuildFailure("APK_VALIDATION_FAILED", "Android SDK zipalign was not found")

    aligned = apk.with_name(f".{apk.name}.aligned.tmp")
    aligned.unlink(missing_ok=True)
    try:
        utils.run_process(
            [zipalign, "-f", "-P", "16", "4", str(apk), str(aligned)],
            silent=True,
        )
        if not aligned.is_file() or aligned.stat().st_size == 0:
            raise BuildFailure(
                "APK_VALIDATION_FAILED",
                f"zipalign did not produce an aligned APK: {apk}",
            )
        utils.run_process(
            [zipalign, "-c", "-P", "16", "4", str(aligned)],
            silent=True,
        )
        aligned.replace(apk)
    finally:
        aligned.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# Main build
# ---------------------------------------------------------------------------

def _safe_artifact_part(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "-", value).strip("-") or "unknown"


def _deliverable_apk_name(app_name: str, arch: str, source_name: str, version: str) -> str:
    """Filename for a deliverable APK, with every part sanitized at creation.

    Version strings are free text from providers (e.g. ``351.11 - Stable``);
    embedding one raw lets ``/``/``\\`` become path separators, ``:`` break
    Windows checkouts, and GitHub's upload sanitization rewrite (and
    potentially collide) names downstream — the run-#12 failure class, one
    layer earlier. Sanitize here so the name is identical at creation,
    recording, upload and publication.
    """
    return (
        f"{_safe_artifact_part(app_name)}-{_safe_artifact_part(arch)}-"
        f"{_safe_artifact_part(source_name)}-v{_safe_artifact_part(version)}.apk"
    )


def _stage_unmodified_base_apk(
    input_apk: Path,
    app_name: str,
    source: str,
    arch: str,
    version: str,
) -> Path:
    """Preserve the exact provider payload for pre-patch malware scanning."""
    output_dir = Path("base-apk-scan-out")
    output_dir.mkdir(parents=True, exist_ok=True)
    suffix = input_apk.suffix.lower() or ".apk"
    target = output_dir / (
        f"{_safe_artifact_part(app_name)}-"
        f"{_safe_artifact_part(source)}-"
        f"{_safe_artifact_part(arch)}-"
        f"v{_safe_artifact_part(version)}{suffix}"
    )
    temporary = target.with_name(f".{target.name}.part")
    shutil.copy2(input_apk, temporary)
    temporary.replace(target)
    logging.info("Preserved unmodified base APK for VirusTotal: %s", target)
    return target


def _remove_staged_base_apk(app_name: str, source: str, arch: str) -> None:
    output_dir = Path("base-apk-scan-out")
    prefix = (
        f"{_safe_artifact_part(app_name)}-"
        f"{_safe_artifact_part(source)}-"
        f"{_safe_artifact_part(arch)}-v"
    )
    if not output_dir.is_dir():
        return
    for candidate in output_dir.iterdir():
        if candidate.is_file() and candidate.name.startswith(prefix):
            candidate.unlink(missing_ok=True)


def _write_build_report(
    app_name: str,
    source: str,
    version: str,
    source_name: str,
    enables: list[str],
    disables: list[str],
    patch_config: PatchConfig,
    status: str,
    error_category: str | None = None,
    error_summary: str | None = None,
    failed_patches: list[str] | None = None,
    required_patches: list[str] | None = None,
    applied_patches: list[str] | None = None,
    applying_count: int | None = None,
    output_apks: list[str] | None = None,
    output_package: str | None = None,
    output_version_code: int | None = None,
) -> None:
    """Persist patch selection for the workflow's human-readable summary."""
    # The CLI reports explicitly disabled, version-unsupported
    # patches as failed; they were never requested to apply.
    _disabled_names = {
        disables[index + 1].casefold()
        for index in range(0, len(disables), 2)
        if index + 1 < len(disables)
    }
    failed_patches = [
        name
        for name in dict.fromkeys(failed_patches or [])
        if name.casefold() not in _disabled_names
    ]
    required_patches = list(dict.fromkeys(required_patches or []))
    _applied_reported = applied_patches is not None
    if applied_patches is None:
        # Before patch execution there is no actual CLI result yet. Keep the
        # existing selection-based preview for the intermediate report only.
        applied_patches = [
            enables[index + 1]
            for index in range(0, len(enables), 2)
            if index + 1 < len(enables)
            and enables[index + 1] not in failed_patches
        ]
    else:
        applied_patches = list(dict.fromkeys(applied_patches))
    excluded_patches = [
        {
            "name": disables[index + 1],
            "reason": "explicitly disabled in my-patch-config.json or patches allowlist",
        }
        for index in range(0, len(disables), 2)
        if index + 1 < len(disables)
    ]
    # Selected patches the CLI silently skipped (neither applied nor
    # reported failed) are recorded as exclusions with the reason, so
    # the release record shows what is missing and why.  They are not
    # feature failures: a dynamically selected patch the CLI pruned
    # (version/dependency check) must not make the leg partial and
    # unpublishable.  Required/requested patches never reach here as
    # success -- the semantic gate fails the build first.  The
    # "[runtime-skipped]" prefix keeps them report-only for issue
    # lifecycle (scripts/report_build_failure.py).
    skipped_patches: list[str] = []
    if _applied_reported:
        _must_apply = {
            name.casefold()
            for name in required_patches + list(patch_config.force_enable)
        }
        skipped_patches = [
            name
            for name in _silently_skipped_patches(
                [
                    enables[index + 1]
                    for index in range(0, len(enables) - 1, 2)
                ],
                applied_patches,
                failed_patches,
                [item["name"] for item in excluded_patches],
            )
            if name.casefold() not in _must_apply
        ]
        excluded_patches = excluded_patches + [
            {
                "name": name,
                "reason": (
                    "[runtime-skipped] selected but CLI neither applied "
                    "nor reported it failed (likely version/dependency "
                    "check); excluded from this build"
                ),
            }
            for name in skipped_patches
        ]
    requested_patches = sorted(set(patch_config.force_enable))
    missing_requested = [
        {
            "name": name,
            "reason": "requested by force_enable but CLI did not report it as applied",
        }
        for name in requested_patches
        if name not in applied_patches and name not in {item["name"] for item in excluded_patches}
    ]
    feature_failures = excluded_patches + missing_requested
    required_failures = [
        name for name in required_patches
        if name not in applied_patches
    ]
    # Explicitly disabled patches are a configuration choice, not a
    # partial application: only requested-but-missing or failed
    # patches make the build partial.  Counting disables here made
    # every leg with a disable list (e.g. youtube-music/Anddea)
    # permanently success_partial and unpublishable.
    partial = bool(missing_requested or failed_patches)
    lifecycle_status = (
        "success_full"
        if status == "success" and not partial
        else "success_partial"
        if status == "success" and partial
        else "failure"
    )
    report = {
        "app_name": app_name,
        "source": source,
        "patch_source": source_name,
        "source_name": source_name,
        "version": version,
        # RC7-02: the Android build-tools version the signing and
        # verification tools were resolved from, so a build's record
        # names the exact tool that signed it.
        "build_tools_version": apk_identity.PINNED_BUILD_TOOLS_VERSION,
        # RC8-01: the resolved Temurin JDK build that ran apksigner
        # and keytool for this build (JDK_VERSION env, from the
        # Setup Java step's version output). None on local runs
        # where the env is not set.
        "jdk_version": os.environ.get("JDK_VERSION") or None,
        "status": status,
        "lifecycle_status": lifecycle_status,
        "requested_patches": requested_patches,
        "requested_options": [
            {"patch": option.patch, "key": option.key, "value": option.value}
            for option in patch_config.options
        ],
        "applying_count": applying_count,
        "applied_patches": applied_patches,
        "excluded_patches": excluded_patches,
        "skipped_patches": skipped_patches,
        "disabled_patches": [item["name"] for item in excluded_patches],
        "feature_failures": feature_failures,
        "failed_patches": failed_patches,
        "required_patches": required_patches,
        "required_failures": required_failures,
        "required_patches_satisfied": not required_failures,
        "fully_applied": status == "success" and not partial,
        "error_category": error_category,
        "error_summary": error_summary,
        # The exact files this build produced. Downstream collection
        # selects outputs from this list instead of globbing the working
        # directory, so stray or rejected intermediates are never
        # picked up by name pattern.
        "output_apks": list(output_apks or []),
        # Signed output identity, so the successful-state job can
        # advance the versionCode floor registry after publication.
        "output_package": output_package,
        "output_version_code": output_version_code,
    }
    # Multi-arch builds write this same fixed path once per arch; merge
    # the recorded outputs across iterations instead of letting the
    # last arch overwrite the earlier ones (their APKs still exist and
    # downstream consumers read this list as authoritative).
    existing_path = Path("build-metadata") / "build-report.json"
    if output_apks and existing_path.is_file():
        try:
            existing = json.loads(existing_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            existing = None
        if (
            isinstance(existing, dict)
            and existing.get("app_name") == app_name
            and existing.get("source") == source
            and isinstance(existing.get("output_apks"), list)
        ):
            merged = list(existing["output_apks"])
            for name in report["output_apks"]:
                if name not in merged:
                    merged.append(name)
            report["output_apks"] = merged
    path = Path("build-metadata") / "build-report.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def write_handover_manifest(
    build_status: str,
    output_apks: list[str] | None = None,
    *,
    stage_outcome: str = "success",
    path: Path | None = None,
) -> Path:
    """Write the build->upload handover manifest (HQ-H-07).

    The manifest carries not just the two outcome strings the upload
    job gates on, but the exact output file list with SHA-256 digests,
    so the receiving side (scripts/record_build_status.py:
    verify_handover_digests) can prove the files it publishes are the
    files this build produced -- a same-name substitution is detected
    instead of silently uploaded.
    """
    target = path or Path("build-handover.txt")
    lines = [
        f"stage_outcome={stage_outcome}",
        f"build_status={build_status}",
    ]
    for name in output_apks or []:
        artifact = Path(name)
        if not artifact.is_file():
            artifact = target.parent / artifact.name
        digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
        lines.append(f"file={artifact.name}")
        lines.append(f"sha256={digest}")
        lines.append(f"size={artifact.stat().st_size}")
    target.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return target


def _write_failure_report(
    app_name: str,
    source: str,
    arch: str,
    category: str,
    message: str,
) -> None:
    """Write failure metadata even when the build stopped before patch selection.

    When a fuller report already exists for this build (e.g. _write_build_report
    recorded the version and patch selection before a semantic patch failure),
    merge into it instead of overwriting: only the status/error fields are
    updated, so the recorded version and patch metadata survive.
    """
    path = Path("build-metadata") / "build-report.json"
    report: dict = {}
    try:
        existing = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(existing, dict):
            report = existing
    except (OSError, json.JSONDecodeError):
        report = {}
    # Keep enough of the message for diagnosis: the old 500-char cut
    # routinely amputated the actual cause out of per-route error chains.
    # Readers that need a short form (issue titles) truncate on their side.
    stored_message = message[:4000]
    report.update(
        {
            "app_name": app_name,
            "source": source,
            "architecture": arch,
            "status": "failure",
            "lifecycle_status": "failure",
            "error_category": category,
            "error_summary": stored_message,
        }
    )
    # Accumulate per-arch failures: the arm64-v8a -> universal retry used to
    # overwrite the first arch's failure with the second's, erasing the
    # original error from the report entirely.
    errors_by_arch = report.get("errors_by_arch")
    errors_by_arch = dict(errors_by_arch) if isinstance(errors_by_arch, dict) else {}
    errors_by_arch[arch] = {
        "error_category": category,
        "error_summary": stored_message,
    }
    report["errors_by_arch"] = errors_by_arch
    report.setdefault("patch_source", source)
    report.setdefault("source_name", source)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        provenance.record_failure(app_name, source, arch, category, stored_message)
    except OSError as error:
        logging.warning("Could not persist build failure metadata: %s", error)


def _download_input_apk(
    app_name: str, source: str, arch: str
) -> tuple[Path, str]:
    """Download the input APK through the one production route.

    PDCA P-55: run_build used to carry its own download chain that
    never tried Google Play, ignored ``google-play-only`` /
    ``google_play_enabled: false`` / ``excluded_providers`` in its
    fallback chain, and recorded provider outcomes without the app
    or cause.  CI never reaches it (the download leg pre-downloads),
    but a local/manual run silently broke those policies (claude's
    play-only, adguard's mirror ban).  Delegate to
    ``scripts.download_apks._download`` -- the route the download leg
    runs -- so there is exactly one download policy.  It re-resolves
    tools/candidates itself; that duplicate local work is the price
    of not maintaining a second, divergent chain.
    """
    # import_module consults sys.modules first, so a module already
    # registered there is the one used.  ``from scripts import
    # download_apks`` instead reads the attribute cached on the
    # package, bypassing a sys.modules replacement entirely.
    # In production both resolve to the same module.
    import importlib

    download_apks = importlib.import_module("scripts.download_apks")

    run_budget.begin_download_run()
    try:
        return download_apks._download(app_name, source, arch)
    except BuildFailure:
        raise
    except Exception as error:
        raise BuildFailure(
            getattr(error, "code", None) or "APK_DOWNLOAD_FAILED",
            f"could not download or validate APK for {app_name} "
            f"from any provider: {type(error).__name__}: {error}",
        ) from error
    finally:
        provider_breaker.flush_outcomes(
            Path(provider_breaker.OUTCOMES_DIRNAME), app_name, source
        )


def run_build(app_name: str, source: str, arch: str = "universal") -> str:
    """Download, patch, and sign one APK. Returns the signed APK path."""

    # ── 0. Load patch config (options) ─────────────────────────────────────
    patch_config = _load_patch_config(app_name, source)
    if patch_config.options:
        logging.info(
            "⚙️  Loaded %d option(s) from my-patch-config.json for '%s' × '%s':",
            len(patch_config.options), app_name, source,
        )
        for opt in patch_config.options:
            logging.info("   • [%s] %s = %r", opt.patch, opt.key, opt.value)

    # ── 1. Download tools ───────────────────────────────────────────────────
    try:
        download_files, source_name = downloader.download_required(source)
    except Exception as error:
        raise BuildFailure(
            "PATCH_APPLY_FAILED",
            f"patch tool or bundle download failed: {type(error).__name__}: {error}",
        ) from error

    logging.info("📦 Downloaded %d file(s) for '%s':", len(download_files), source)
    for f in download_files:
        logging.info("   • %s  (%d bytes)", f.name, f.stat().st_size)

    # ── 2. Detect patching system ────────────────────────────────────────────
    # "morphe-cli" という文字列に依存すると上流のリポジトリ改名
    # （例: MorpheApp/morphe-cli → morphe-desktop）で誤判定するため、
    # .mpp拡張子の有無 → source名 の順でフォールバックする。
    is_reseam = any(f.suffix == ".reseam" for f in download_files)
    is_morphe = any("morphe" in f.name.lower() and f.suffix == ".jar" for f in download_files)
    if not is_morphe:
        is_morphe = any(f.suffix == ".mpp" for f in download_files)
    if not is_morphe:
        is_morphe = "morphe" in source.lower() or "custom" in source.lower()

    logging.info(
        "🔍 Detected: %s patching system",
        "Reseam" if is_reseam else "Morphe" if is_morphe else "ReVanced",
    )

    # ── 3. Locate CLI and patch bundle ───────────────────────────────────────
    if is_reseam:
        cli = utils.find_file(download_files, prefix="reseam-")
        bundle = utils.find_latest_patch_bundle(download_files, (".reseam",))
    elif is_morphe:
        cli = utils.find_morphe_cli(download_files)
        bundle = utils.find_latest_patch_bundle(download_files, (".mpp",))
    else:
        cli = utils.find_file(download_files, contains="revanced-cli", suffix=".jar")
        bundle = utils.find_latest_patch_bundle(download_files, (".rvp", ".mpp"))
        bundle = bundle or utils.find_file(
            download_files, contains="patches", suffix=".jar"
        )

    # 最終フォールバック: 上記の名前ベースの判定がすべて外れても、
    # ダウンロード済みファイルの中に.jarが1つしかなければそれをCLIとみなす。
    # （上流の命名規則が完全に変わった場合の保険。誤検出を避けるため
    #  候補が複数ある場合は使わない。）
    if not cli:
        jar_candidates = [f for f in download_files if f.suffix == ".jar"]
        if len(jar_candidates) == 1:
            cli = jar_candidates[0]
            logging.warning(
                "⚠️  CLI jar not matched by name, but exactly one .jar was "
                "downloaded — using it as a fallback: %s", cli.name,
            )

    if not cli:
        logging.error(
            "❌ FATAL: CLI jar not found for source '%s' (is_morphe=%s). "
            "Downloaded files: %s. This usually means the upstream CLI "
            "repository renamed its release asset — check sources/%s.json "
            "and scripts/download_all_tools.py.",
            source, is_morphe, [f.name for f in download_files], source,
        )
        raise BuildFailure("PATCH_APPLY_FAILED", "CLI jar was not found in downloaded tools")
    if not bundle:
        logging.error(
            "❌ FATAL: Patch bundle not found for source '%s' (is_morphe=%s). "
            "Downloaded files: %s.",
            source, is_morphe, [f.name for f in download_files],
        )
        raise BuildFailure("PATCH_APPLY_FAILED", "patch bundle was not found in downloaded tools")

    logging.info("✅ CLI:    %s", cli.name)
    logging.info("✅ Bundle: %s", bundle.name)

    # Re-derive system type from actual files (bundle extension is authoritative)
    if bundle.suffix == ".mpp":
        is_morphe = True
    if bundle.suffix == ".reseam":
        is_reseam = True
        is_morphe = False
    cli_ver = (
        "reseam" if is_reseam else "morphe" if is_morphe
        else _cli_version(cli)
    )

    # ── 4. Download input APK ────────────────────────────────────────────────
    input_apk: Path | None = None
    version:   str  | None = None
    package = providers.configured_package(app_name)
    if not package:
        logging.error("❌ FATAL: No package ID configured for '%s'.", app_name)
        exit(1)
    preloaded_apk = getenv("PRE_DOWNLOADED_APK")
    # Which provider actually served the input APK, for the
    # provider-aware signer pin at the final gate (an F-Droid
    # rebuild must not be judged by the developer pin, PDCA P-06).
    # Pre-downloaded inputs carry it in the manifest handover;
    # direct downloads record it in provenance (read below).
    input_provider: str | None = getenv("PRE_DOWNLOADED_PROVIDER") or None
    if preloaded_apk:
        for leftover in Path(".").glob("cached-*.apk"):
            leftover.unlink(missing_ok=True)
        preloaded_source = Path(preloaded_apk)
        version = getenv("PRE_DOWNLOADED_VERSION")
        if not preloaded_source.is_file() or not version:
            raise BuildFailure(
                "APK_DOWNLOAD_FAILED",
                "pre-downloaded APK or version is invalid",
            )
        input_apk = Path(f".build-input-{arch}{preloaded_source.suffix}")
        shutil.copy2(preloaded_source, input_apk)
        logging.info("✅ Using pre-downloaded APK input: %s", input_apk)
    else:
        compatible_versions = utils.get_supported_version_candidates(
            package,
            str(cli),
            str(bundle),
        )

        # PDCA P-55: one download policy.  The production download
        # leg's route decides provider order, Play policy, exclusions
        # and outcome recording; this build entrypoint only gates and
        # patches what it returns.
        input_apk, version = _download_input_apk(app_name, source, arch)
        from src import provenance

        input_provider = (
            provenance.recorded_provider(app_name, arch, version)
            or input_provider
        )
        logging.info(
            "✅ APK obtained via the production download route: %s v%s",
            input_apk.name,
            version,
        )

    def _evict_if_cache_restored() -> None:
        # A rejected cache-restored file must not be restored again on
        # the next build: evict the staged asset for this key.
        if input_apk is not None and input_apk.name.startswith("cached-"):
            apk_cache.evict(package, version or "")

    def _gate_candidate() -> VersionCandidate | None:
        # W1-05: the identity gates below must verify versionCode as
        # well as the version name. A name-only candidate lets a
        # sibling build sharing the versionName (phone vs TV) pass.
        # Mirrors download_apks._expected_candidate: an explicit code
        # is used as-is; otherwise the code dynamically discovered
        # during this run's resolution is attached strictly (raw
        # dropped). The pre-downloaded path takes the code the download
        # leg recorded from the file's own manifest.
        if not version:
            return None
        if preloaded_apk:
            preloaded_code = getenv("PRE_DOWNLOADED_VERSION_CODE")
            if preloaded_code:
                # Audit D10 (A-gates): a malformed recorded code must fail
                # as a gate failure, not as a bare ValueError escaping the
                # identity error handling.
                if not preloaded_code.strip().isdigit():
                    raise BuildFailure(
                        "APK_VALIDATION_FAILED",
                        "PRE_DOWNLOADED_VERSION_CODE is not numeric: "
                        f"{preloaded_code!r}",
                    )
                recorded = preloaded_code.strip()
                # HQ-H-08: the recorded code was read from the
                # downloaded file itself, so it must never be the sole
                # source of the expected identity.  Cross-check it
                # against live metadata resolution (the same sources
                # the download side uses); a mismatch fails the gate
                # instead of being warned away.
                live = versioning.discovered_version_code(package, version)
                if live and live != recorded:
                    raise BuildFailure(
                        "APK_VERSION_MISMATCH",
                        "pre-downloaded versionCode "
                        f"{recorded} disagrees with live metadata "
                        f"resolution {live} for {package} {version}",
                    )
                return VersionCandidate(name=version, code=live or recorded)
            logging.warning(
                "Identity gate for %s: no PRE_DOWNLOADED_VERSION_CODE was "
                "recorded; validating %s on the versionName alone",
                app_name,
                version,
            )
            # HQ-H-08: before degrading to name-only, try the live
            # metadata resolution the download side uses.
            live = versioning.discovered_version_code(package, version)
            if not live:
                try:
                    from src import play_version_resolver

                    live = play_version_resolver.resolve_version_code(
                        package,
                        version,
                        context=f"identity gate for {app_name}",
                    )
                except Exception:
                    live = None
            if live:
                return VersionCandidate(name=version, code=live)
            logging.warning(
                "Identity gate for %s: no PRE_DOWNLOADED_VERSION_CODE was "
                "recorded and live resolution found no code; validating "
                "%s on the versionName alone",
                app_name,
                version,
            )
            return VersionCandidate(name=version)
        match = next(
            (c for c in compatible_versions if c.canonical == version),
            None,
        )
        if match is None:
            discovered_only = versioning.discovered_version_code(package, version)
            if discovered_only:
                return VersionCandidate(name=version, code=discovered_only)
            if len(compatible_versions) > 0:
                # HQ #7: the bundle declares explicit versions and
                # this leg's version is none of them, with no code
                # resolved either. Stop the leg; a name-only gate
                # would pass any same-name sibling build.
                raise BuildFailure(
                    "APK_VALIDATION_FAILED",
                    f"identity gate for {app_name}: version {version} "
                    "matches no patch-compatible candidate and no "
                    "versionCode was resolved; refusing to validate "
                    "on the versionName alone",
                )
            logging.warning(
                "Identity gate for %s: no compatible candidate matches %s; "
                "validating on the versionName alone",
                app_name,
                version,
            )
            return VersionCandidate(name=version)
        if match.code:
            # Audit A-C1/B-01: never return a candidate carrying the patch
            # CLI ``raw`` form to a gate; rebuild it as an exact
            # (name, code) identity so the versionCode is always compared.
            return VersionCandidate(name=match.name, code=match.code)
        discovered = versioning.discovered_version_code(package, version)
        if discovered:
            return VersionCandidate(name=match.name, code=discovered)
        # HQ #7: an explicit patch-compatible version whose code no
        # route resolved stops the leg here. Degrading to a
        # versionName-only gate would pass a same-name sibling build
        # (phone/TV, arch variant) with any versionCode.
        raise BuildFailure(
            "APK_VALIDATION_FAILED",
            f"identity gate for {app_name}: explicit version {version} "
            "has no resolved versionCode; refusing to validate on "
            "the versionName alone",
        )

    def _gate_strict(candidate: VersionCandidate | None) -> bool:
        # HQ #7: matches_strict at the build/upload gate whenever a
        # versionCode is known. An explicit version with no resolved
        # code already stopped the leg in _gate_candidate; the only
        # code-less candidates reaching a gate are unrestricted /
        # pre-downloaded legs whose download gate already ran.
        return candidate is not None and bool(candidate.code)

    # ABI gate for every acquisition path above (pre-downloaded input,
    # provider downloads, and the fallback chain). The nested-ABI check
    # inspects split-bundle modules as well as plain APKs, so an input whose
    # native libraries cannot serve the target architecture is rejected
    # here instead of slipping through to the patcher.
    try:
        accepted_abis = apk_validation.validate_required_abi(input_apk, arch)
    except apk_validation.AbiMismatchError as error:
        # W1-26: ABI unavailability is not a validation failure -- the
        # universal retry in main() must be allowed to fire, and it
        # skips only APK_VALIDATION_FAILED/APK_TOO_LARGE.
        _evict_if_cache_restored()
        raise BuildFailure("APK_ABI_UNAVAILABLE", str(error)) from error
    except apk_validation.ApkValidationError as error:
        _evict_if_cache_restored()
        raise BuildFailure("APK_VALIDATION_FAILED", str(error)) from error
    logging.info(
        "Input ABI gate: %s provides %s for target %s",
        input_apk.name,
        ", ".join(sorted(accepted_abis)) or "no native libraries",
        arch,
    )

    # Identity gate for every acquisition path above (pre-downloaded
    # input, provider downloads, fallback chain): the file itself must
    # prove package + version, and its signer must match the metadata
    # pin when one is configured (fail-closed). Provider-internal checks
    # do not cover the pre-downloaded and fallback-chain paths, which
    # previously trusted their caller's version string outright.
    try:
        gate_candidate = _gate_candidate()
        input_identity = apk_identity.validate_identity(
            input_apk,
            package,
            gate_candidate,
            expected_signing_cert_sha256=providers.signing_cert_sha256(
                app_name, input_provider
            ),
            strict_version=_gate_strict(gate_candidate),
            require_signer=True,
        )
    except apk_identity.ApkIdentityError as error:
        _evict_if_cache_restored()
        raise _failure_from(error) from error
    logging.info(
        "Identity gate: %s %s (%s)",
        input_identity.package_name,
        input_identity.version_name,
        input_identity.version_code or "?",
    )

    downloaded_size = input_apk.stat().st_size
    logging.info("[SIZE] downloaded: %d bytes (%s)", downloaded_size, input_apk.name)
    if downloaded_size > 2 * 1024 * 1024 * 1024:
        # Fail here with a dedicated category instead of after minutes
        # of merging/patching: VirusTotal's upload cap and the release
        # pipeline cannot handle inputs this large anyway.
        raise BuildFailure(
            "APK_TOO_LARGE",
            f"downloaded APK is {downloaded_size} bytes, over the 2 GiB "
            "pipeline limit; refusing to patch an input the release "
            "pipeline cannot scan or ship",
        )

    # Preserve the provider payload before extraction, patching, architecture
    # filtering, or signing changes any byte. VirusTotal scans this unmodified
    # download in the release job.
    _stage_unmodified_base_apk(input_apk, app_name, source, arch, version)

    # ── 5. Prepare the patch input ──────────────────────────────────────────
    # Split bundles (.apkm/.xapk/.apks) are passed to the Morphe CLI as they are;
    # it merges the modules and then patches the merged APK.  A CLI that cannot
    # read bundles (ReVanced CLI) gets an APKEditor-merged APK instead, which is
    # that project's documented workflow.  Merging always happens BEFORE patching.
    split_bundle: Path | None = None
    # HQ-C-04: dispatch on content, not filename suffix -- a genuine
    # single APK served under a non-.apk name is not a split bundle,
    # and a container named .apk is one.
    if apk_identity.is_split_container(input_apk):
        split_bundle = input_apk
        try:
            apk_validation.validate_required_entries(
                split_bundle,
                providers.required_apk_entries(app_name),
            )
        except apk_validation.ApkValidationError as error:
            raise _failure_from(error) from error
        if (
            is_morphe
            and not providers.merge_split_bundles_with_apkeditor(app_name)
        ):
            input_apk = _prepare_bundle_input(split_bundle)
        else:
            input_apk = _merge_bundle_with_apkeditor(split_bundle, app_name, arch)

    if split_bundle is not None and not apk_identity.is_split_container(input_apk):
        # Judge the merged APK's identity now, so container-delivered
        # apps are held to the same standard as plain APKs. (Bundles
        # the Morphe CLI merges internally never materialize as a file
        # here and cannot be re-checked; their modules were
        # identity-checked pre-merge.) The signer pin is NOT re-checked
        # here: merging rewrites the archive, so the original v2/v3
        # signature cannot verify on the merged file (aliexpress died
        # with a CHUNKED_SHA256 digest mismatch). Every module's signer
        # was already verified against the pin by the pre-merge
        # identity gate on the container itself.
        try:
            merged_candidate = _gate_candidate()
            merged_identity = apk_identity.validate_identity(
                input_apk,
                package,
                merged_candidate,
                strict_version=_gate_strict(merged_candidate),
            )
        except apk_identity.ApkIdentityError as error:
            raise _failure_from(error) from error
        logging.info(
            "Merged-output identity: %s %s (%s)",
            merged_identity.package_name,
            merged_identity.version_name,
            merged_identity.version_code or "?",
        )

    if split_bundle is None or not apk_identity.is_split_container(input_apk):
        logging.info("Validating patch input for '%s' architecture…", arch)
        try:
            input_abis = apk_validation.validate_apk(
                input_apk,
                expected_abi=arch,
                validate_app_requirements=True,
            )
        except apk_validation.AbiMismatchError as error:
            raise BuildFailure("APK_ABI_UNAVAILABLE", str(error)) from error
        except apk_validation.ApkValidationError as error:
            raise BuildFailure("APK_VALIDATION_FAILED", str(error)) from error
        logging.info(
            "Validated input APK: %s bytes (ABIs: %s)",
            input_apk.stat().st_size,
            ", ".join(sorted(input_abis)) or "none",
        )
    else:
        # Morphe bundles skip the full validate_apk checks above, but the
        # ABI requirement is still enforced on the prepared bundle (the
        # nested check sees the modules the CLI will merge).
        try:
            bundle_abis = apk_validation.validate_required_abi(input_apk, arch)
        except apk_validation.AbiMismatchError as error:
            raise BuildFailure("APK_ABI_UNAVAILABLE", str(error)) from error
        except apk_validation.ApkValidationError as error:
            raise BuildFailure("APK_VALIDATION_FAILED", str(error)) from error
        # HQ-M-08: the Morphe CLI merges this bundle internally and
        # the merged file never materializes here, so this path must
        # not bypass verification: re-verify the bundle's own identity
        # (package + name + code + signer pin) at prepare time, and
        # rely on _verify_output_identity on the CLI-produced output
        # file (which does exist) after patching/signing.
        try:
            bundle_candidate = _gate_candidate()
            bundle_identity = apk_identity.validate_identity(
                input_apk,
                package,
                bundle_candidate,
                expected_signing_cert_sha256=providers.signing_cert_sha256(
                    app_name, input_provider
                ),
                strict_version=_gate_strict(bundle_candidate),
                require_signer=True,
            )
        except apk_identity.ApkIdentityError as error:
            raise _failure_from(error) from error
        logging.info(
            "Split bundle accepted as patch input: %s (%d bytes, ABIs: %s, "
            "identity %s %s (%s))",
            input_apk.name,
            input_apk.stat().st_size,
            ", ".join(sorted(bundle_abis)) or "none",
            bundle_identity.package_name,
            bundle_identity.version_name,
            bundle_identity.version_code or "?",
        )
    prepared_size = input_apk.stat().st_size
    logging.info("[SIZE] prepared: %d bytes (%s)", prepared_size, input_apk.name)

    # ── 6. Version compatibility policy ─────────────────────────────────────
    # --force skips the CLI's app-version check.  Use it only when the version
    # being patched is not one the bundle declares as supported, so a wrong
    # version can never be silently "patched" with every patch skipped.
    force_version_check = _needs_force(package, cli, bundle, version, is_morphe)

    # ── 7. Build patch selection (dynamic from patches-list.json) ───────────
    enables, disables = _build_patch_flags(
        app_name=app_name,
        source=source,
        cli_ver=cli_ver,
        patch_config=patch_config,
        tools_dir=Path("tools"),
    )

    # ── 7b. Build option flags ───────────────────────────────────────────────
    selected_options = _selected_patch_options(patch_config.options, enables)
    option_flags = _build_option_flags(selected_options, cli_ver)
    _write_build_report(
        app_name,
        source,
        version,
        source_name,
        enables,
        disables,
        patch_config,
        "patching",
    )

    # ── 8. Patch ─────────────────────────────────────────────────────────────
    output_apk = Path(
        f"{_safe_artifact_part(app_name)}-{_safe_artifact_part(arch)}"
        f"-patch-v{_safe_artifact_part(version)}.apk"
    )
    logging.info("🔧 Patching with %s CLI (%s)…", cli_ver, cli.name)
    patch_failure_parser = PatchFailureParser()
    safe_name = _safe_artifact_part(app_name)
    result_file = Path(f".patch-result-{safe_name}-{arch}.json").resolve()
    result_file.unlink(missing_ok=True)
    # A7-06: unlink the patch output itself before the CLI runs, at
    # the same level of defence as result_file above.  A CLI that
    # exits successfully without writing must then be caught by the
    # output_apk.exists() check below, instead of a stale file from
    # an earlier invocation passing as this run's output.
    output_apk.unlink(missing_ok=True)
    # Per-run scratch space (--temporary-files-path): a concurrent or later CLI
    # invocation can never purge another run's working files.
    scratch_dir = Path(f".morphe-tmp-{safe_name}-{arch}").resolve()
    shutil.rmtree(scratch_dir, ignore_errors=True)
    scratch_dir.mkdir(parents=True)

    try:
        if is_reseam:
            _patch_reseam(
                cli, bundle, input_apk, output_apk, enables, disables,
                selected_options, app_name, source,
                patch_failure_parser,
            )
        elif is_morphe:
            _patch_morphe(
                cli, bundle, input_apk, output_apk, enables, disables,
                option_flags, selected_options, patch_failure_parser,
                result_file=result_file,
                temp_dir=scratch_dir,
                force=force_version_check,
            )
        elif cli_ver in ("v4", "v5plus"):
            _patch_revanced(
                cli, bundle, input_apk, output_apk, enables, disables,
                option_flags, cli_ver, patch_failure_parser,
            )
        else:
            _patch_legacy(
                cli, bundle, input_apk, output_apk, enables, disables,
                option_flags, patch_failure_parser,
            )
    except Exception as error:
        _discard_patch_inputs(split_bundle, input_apk)
        # A failed CLI can still leave a partial output behind; never
        # let it linger in the working directory (see the cleanup note
        # at the validation section below).
        output_apk.unlink(missing_ok=True)
        raise BuildFailure(
            "PATCH_APPLY_FAILED",
            f"patch CLI failed: {type(error).__name__}: {error}",
        ) from error
    finally:
        shutil.rmtree(scratch_dir, ignore_errors=True)

    if not output_apk.exists():
        logging.error(
            "❌ FATAL: Patched APK not found after patching (%s). "
            "The patch command likely failed silently.",
            output_apk,
        )
        _discard_patch_inputs(split_bundle, input_apk)
        raise BuildFailure("PATCH_APPLY_FAILED", "patch CLI did not produce an APK")

    # Fingerprint the untouched patch input before it is discarded, so
    # the patched output can be checked for silent content loss (DEX
    # files, resources.arsc, the target ABI's libraries) below.
    try:
        input_profile = apk_validation.entry_profile(input_apk)
    except apk_validation.ApkValidationError as error:
        input_profile = None
        profile_error: Exception | None = error
    else:
        profile_error = None
    if input_profile is None:
        # RC-C C-A3: an unreadable input profile used to disable the
        # content-loss comparison for the whole build. Fail closed: without
        # a fingerprint there is no way to prove the output kept its DEX,
        # resources and target-ABI libraries.
        raise BuildFailure(
            "APK_VALIDATION_FAILED",
            f"cannot fingerprint patch input: {profile_error}",
        ) from profile_error

    def _check_entries_preserved(stage: str) -> None:
        try:
            apk_validation.validate_entries_preserved(
                input_profile, output_apk, expected_abi=arch
            )
        except apk_validation.AbiMismatchError as error:
            # Audit D7: a pure ABI loss is APK_ABI_UNAVAILABLE so the
            # universal retry can fire; catching only the parent class
            # here made validate_entries_preserved's AbiMismatchError
            # branch dead on every output-side path.
            raise BuildFailure(
                "APK_ABI_UNAVAILABLE", f"{stage}: {error}"
            ) from error
        except apk_validation.ApkValidationError as error:
            raise BuildFailure(
                "APK_VALIDATION_FAILED", f"{stage}: {error}"
            ) from error

    def _verify_output_identity(stage: str, apk_path: Path) -> None:
        # W1-27: structural validation proves the output is *an* APK;
        # only an identity check proves it is still the gated app at
        # the gated version. A merge/patch mix-up that produced a valid
        # APK of something else would otherwise be signed and shipped.
        # No signer pin here: signing replaces the original certificate
        # with the pipeline's own key.
        try:
            candidate = _gate_candidate()
            allowed_packages, allowed_codes = _declared_output_identity(
                package,
                source,
                patch_config,
                candidate.code if candidate else None,
            )
            verified = apk_identity.validate_identity(
                apk_path,
                package,
                candidate,
                allowed_package_names=allowed_packages,
                allowed_version_codes=allowed_codes,
                strict_version=_gate_strict(candidate),
            )
        except apk_identity.ApkIdentityError as error:
            raise BuildFailure(
                _failure_from(error).category, f"{stage}: {error}"
            ) from error
        except version_code_floor.VersionCodeFloorError as error:
            # PDCA P-70: a corrupt floor registry must surface as
            # itself, not as an identity mismatch.
            raise BuildFailure(
                "APK_VALIDATION_FAILED",
                f"{stage}: version-code floor registry unreadable: {error}",
            ) from error
        if app_name == "gboard":
            from src.gboard_multi import GBOARD_LEG_IDENTITIES

            expected = GBOARD_LEG_IDENTITIES.get(source)
            if expected is None:
                raise BuildFailure(
                    "APK_PACKAGE_MISMATCH",
                    f"{stage}: Gboard source {source} is not a side-by-side leg",
                )
            expected_package, expected_label = expected
            if verified.package_name != expected_package:
                raise BuildFailure(
                    "APK_PACKAGE_MISMATCH",
                    f"{stage}: Gboard {source} package "
                    f"{verified.package_name!r} != fixed {expected_package!r}",
                )
            if verified.app_label != expected_label:
                raise BuildFailure(
                    "APK_PACKAGE_MISMATCH",
                    f"{stage}: Gboard {source} app label "
                    f"{verified.app_label!r} != fixed {expected_label!r}",
                )
            try:
                authorities = apk_identity.read_provider_authorities(apk_path)
            except apk_identity.ApkIdentityError as error:
                raise BuildFailure(
                    _failure_from(error).category, f"{stage}: {error}"
                ) from error
            foreign = [
                authority
                for authority in authorities
                if authority != expected_package
                and not authority.startswith(expected_package + ".")
            ]
            if foreign:
                raise BuildFailure(
                    "APK_PACKAGE_MISMATCH",
                    f"{stage}: Gboard {source} provider authorities not "
                    f"renamed with the package: {', '.join(foreign)}",
                )
            logging.info(
                "%s: Gboard %s identity %s / %s, %d provider authorities",
                stage,
                source,
                verified.package_name,
                verified.app_label,
                len(authorities),
            )
        logging.info(
            "%s: verified %s %s (%s)",
            stage,
            verified.package_name,
            verified.version_name,
            verified.version_code or "?",
        )

    _discard_patch_inputs(split_bundle, input_apk)

    # The CLI's own structured result is authoritative for what was applied and
    # why a patch failed; the streamed log is only the fallback for CLI releases
    # that do not offer --result-file.
    # From here until signing completes, any failure must remove the
    # intermediate patched APK (and a partial signed output): it sits
    # in the working directory under a publishable-looking name, and
    # later glob-based collection could otherwise upload or publish a
    # rejected build.
    signed_apk = Path(_deliverable_apk_name(app_name, arch, source_name, version))
    try:
        patch_result = _read_patch_result(result_file)
        result_file.unlink(missing_ok=True)
        if patch_result is not None:
            patch_failure_parser.adopt_result(patch_result)
            for step in patch_result.failed_steps:
                logging.warning("CLI step %s reported failure", step)
            for name, error_text in patch_result.failed.items():
                logging.error("Patch failed: %s: %s", name, _first_error_line(error_text))
        elif is_morphe and cli_compat.supports_flag(cli, "patch", "--result-file"):
            # RC-C C-A5: this CLI advertises --result-file and was invoked
            # with it, so a missing result file means the run's structured
            # outcome was lost — patch success would rest entirely on the
            # streamed-log parser. Fail instead of guessing.
            raise BuildFailure(
                "PATCH_APPLY_FAILED",
                "CLI supports --result-file but wrote no result file",
            )
        elif is_morphe:
            logging.warning(
                "CLI wrote no result file; falling back to the streamed log for patch outcomes"
            )

        if (
            patch_result is not None
            and not patch_result.reported_success
            and not patch_result.failed
        ):
            # The CLI's own verdict is failure, but no individual patch
            # failed (e.g. a failed REBUILDING step). adopt_result only
            # carries patch names, so this verdict used to be dropped here
            # and the partial output signed and published as a success.
            summary = "CLI reported an unsuccessful patch run"
            if patch_result.failed_steps:
                summary += "; failed steps: " + ", ".join(patch_result.failed_steps)
            _write_build_report(
                app_name,
                source,
                version,
                source_name,
                enables,
                disables,
                patch_config,
                "failure",
                error_category="PATCH_APPLY_FAILED",
                error_summary=summary,
                failed_patches=[],
                required_patches=patch_config.required,
                applied_patches=patch_failure_parser.applied_result(),
                applying_count=patch_failure_parser.applying_count,
            )
            raise BuildFailure("PATCH_APPLY_FAILED", summary)

        try:
            output_abis = apk_validation.validate_apk(output_apk, expected_abi=arch)
        except apk_validation.AbiMismatchError as error:
            raise BuildFailure("APK_ABI_UNAVAILABLE", str(error)) from error
        except apk_validation.ApkValidationError as error:
            raise BuildFailure("APK_VALIDATION_FAILED", str(error)) from error
        _check_entries_preserved("patched output lost content versus the patch input")
        logging.info(
            "Validated patched APK: %s bytes (ABIs: %s)",
            output_apk.stat().st_size,
            ", ".join(sorted(output_abis)) or "none",
        )
        # Architecture filtering rewrites the ZIP and therefore invalidates its
        # current signature. Do it only after all patches have read stock metadata;
        # the normal final signing step immediately below signs these exact bytes.
        _strip_libs(output_apk, arch)
        try:
            output_abis = apk_validation.validate_apk(output_apk, expected_abi=arch)
        except apk_validation.AbiMismatchError as error:
            raise BuildFailure(
                "APK_ABI_UNAVAILABLE",
                f"architecture filtering removed the target ABI: {error}",
            ) from error
        except apk_validation.ApkValidationError as error:
            raise BuildFailure(
                "APK_VALIDATION_FAILED",
                f"architecture filtering invalidated patched APK: {error}",
            ) from error
        _check_entries_preserved("architecture filtering lost content versus the patch input")
        _verify_output_identity("patched output identity mismatch", output_apk)
        logging.info(
            "Validated architecture-filtered APK (ABIs: %s)",
            ", ".join(sorted(output_abis)) or "none",
        )
        logging.info("[SIZE] patched: %d bytes (%s)", output_apk.stat().st_size, output_apk.name)
        failed_patches = patch_failure_parser.result()
        applied_patches = patch_failure_parser.applied_result()
        applying_count = patch_failure_parser.applying_count
        semantic_failure = _semantic_patch_failure(
            failed_patches,
            patch_config.required,
            applied_patches,
            applying_count,
            patch_failure_parser.failure_details,
            selected_patches=[
                enables[index + 1] for index in range(0, len(enables) - 1, 2)
            ],
            disabled_patches=[
                disables[index + 1] for index in range(0, len(disables) - 1, 2)
            ],
            requested_patches=patch_config.force_enable,
        )
        for _skipped in _silently_skipped_patches(
            [enables[index + 1] for index in range(0, len(enables) - 1, 2)],
            applied_patches,
            failed_patches,
            [disables[index + 1] for index in range(0, len(disables) - 1, 2)],
        ):
            logging.warning(
                "Patch excluded (CLI neither applied nor reported it "
                "failed; likely version/dependency check): %s",
                _skipped,
            )
        if semantic_failure is not None:
            category, summary, required_failures = semantic_failure
            _write_build_report(
                app_name,
                source,
                version,
                source_name,
                enables,
                disables,
                patch_config,
                "failure",
                error_category=category,
                error_summary=summary,
                failed_patches=failed_patches,
                required_patches=patch_config.required,
                applied_patches=applied_patches,
                applying_count=applying_count,
            )
            raise BuildFailure(category, summary)
        output_size = output_apk.stat().st_size
        if prepared_size and output_size / prepared_size < 0.25:
            logging.warning(
                "Patched APK is only %.1f%% of the untouched patch input size (%d -> %d bytes); "
                "review the patch output carefully",
                output_size / prepared_size * 100,
                prepared_size,
                output_size,
            )

        # ── 9. Align and sign ────────────────────────────────────────────────────
        signed_apk = Path(_deliverable_apk_name(app_name, arch, source_name, version))
        # A merged APK is complete, but a bundle's base module may still declare
        # requiredSplitTypes (e.g. base__abi,base__density). Android then refuses to
        # install it ("failureIncompatible" in Obtainium), so drop those markers.
        # This must run before alignment and signing, which depend on final bytes.
        try:
            removed_split_markers = manifest_split_fix.strip_required_splits(output_apk)
        except manifest_split_fix.ManifestSplitFixError as error:
            raise BuildFailure("APK_VALIDATION_FAILED", str(error)) from error
        if removed_split_markers:
            logging.info(
                "Removed split-required manifest markers (%s) so the single APK installs.",
                ", ".join(removed_split_markers),
            )
        if source == "morphe" and app_name in ("youtube", "youtube-music"):
            # Earlier releases carried versionCode INT_MAX (the bundle's
            # Change version code default, since removed upstream).
            # Shipping the stock code again is a downgrade Android
            # rejects (STATUS_FAILURE_INVALID), so pin INT_MAX here.
            try:
                manifest_split_fix.rewrite_version_code(output_apk, 2147483647)
            except manifest_split_fix.ManifestSplitFixError as error:
                raise BuildFailure("APK_VALIDATION_FAILED", str(error)) from error
            logging.info("Pinned versionCode to 2147483647 for %s.", app_name)
        # A patch bundle's supported-version pin can select an older
        # base than a previous release shipped (AdGuard 4.16.1 ->
        # 4.14.68). Android rejects the lower versionCode as a
        # downgrade, so raise it to the package's published
        # historical maximum before align/sign.
        try:
            floor_package, floor_code, floor_value = (
                version_code_floor.apply_floor(output_apk)
            )
        except (
            version_code_floor.VersionCodeFloorError,
            manifest_split_fix.ManifestSplitFixError,
        ) as error:
            raise BuildFailure("APK_VALIDATION_FAILED", str(error)) from error
        if floor_value and floor_code == floor_value:
            logging.info(
                "versionCode floor for %s: %d (published maximum).",
                floor_package,
                floor_code,
            )
        # extractNativeLibs=false maps .so files straight out of the
        # APK, so every native library must be stored uncompressed.
        # A patch-added library left deflated (Morphe YouTube's
        # libass.so) makes PackageInstaller reject the APK with
        # STATUS_FAILURE_INVALID despite a valid signature.
        try:
            stored_libs = manifest_split_fix.store_native_libs(output_apk)
        except manifest_split_fix.ManifestSplitFixError as error:
            raise BuildFailure("APK_VALIDATION_FAILED", str(error)) from error
        if stored_libs:
            logging.info(
                "Stored native libraries uncompressed (%s) for "
                "extractNativeLibs=false.",
                ", ".join(stored_libs),
            )
        _align_apk(output_apk)
        _sign_apk(output_apk, signed_apk, app_name)
        output_apk.unlink(missing_ok=True)

        if not signed_apk.exists():
            logging.error("❌ FATAL: Signed APK was not produced for '%s'.", app_name)
            raise BuildFailure("PATCH_APPLY_FAILED", "APK signing did not produce the signed APK")

        try:
            apk_validation.validate_apk(signed_apk, expected_abi=arch)
        except apk_validation.AbiMismatchError as error:
            raise BuildFailure("APK_ABI_UNAVAILABLE", str(error)) from error
        except apk_validation.ApkValidationError as error:
            raise BuildFailure("APK_VALIDATION_FAILED", str(error)) from error
        _verify_output_identity("signed output identity mismatch", signed_apk)
        try:
            leftover_split_markers = manifest_split_fix.required_split_attributes(signed_apk)
        except manifest_split_fix.ManifestSplitFixError as error:
            raise BuildFailure("APK_VALIDATION_FAILED", str(error)) from error
        if leftover_split_markers:
            # Never publish an APK that Android will refuse to install.
            raise BuildFailure(
                "APK_VALIDATION_FAILED",
                "signed APK still declares split-required manifest attributes: "
                + ", ".join(leftover_split_markers),
            )
        try:
            bad_libs = manifest_split_fix.uninstallable_native_libs(signed_apk)
        except manifest_split_fix.ManifestSplitFixError as error:
            raise BuildFailure("APK_VALIDATION_FAILED", str(error)) from error
        if bad_libs:
            # Same rule: compressed .so + extractNativeLibs=false is
            # STATUS_FAILURE_INVALID on device, however clean the
            # signature and alignment look here.
            raise BuildFailure(
                "APK_VALIDATION_FAILED",
                "signed APK has compressed native libraries with "
                "extractNativeLibs=false: " + ", ".join(bad_libs),
            )
        try:
            output_package, output_version_code = (
                version_code_floor.verify_floor(signed_apk)
            )
        except (
            version_code_floor.VersionCodeFloorError,
            manifest_split_fix.ManifestSplitFixError,
        ) as error:
            raise BuildFailure("APK_VALIDATION_FAILED", str(error)) from error
        logging.info("[SIZE] signed: %d bytes (%s)", signed_apk.stat().st_size, signed_apk.name)

    except Exception:
        # Cleanup must not depend on the failure being a BuildFailure:
        # raw exceptions from this section (e.g. CalledProcessError
        # re-raised by run_process inside _align_apk) would otherwise
        # leave the publishable-named intermediate behind.
        output_apk.unlink(missing_ok=True)
        signed_apk.unlink(missing_ok=True)
        raise
    _write_build_report(
        app_name,
        source,
        version,
        source_name,
        enables,
        disables,
        patch_config,
        "success",
        failed_patches=failed_patches,
        required_patches=patch_config.required,
        applied_patches=applied_patches,
        applying_count=applying_count,
        output_apks=[signed_apk.name],
        output_package=output_package,
        output_version_code=output_version_code,
    )
    # HQ-H-07: emit the handover manifest (with digests) for the
    # upload side to verify against.
    write_handover_manifest("success", [signed_apk.name])

    _console_print(f"✅ APK built: {signed_apk.name}")
    return str(signed_apk)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    # HQ-C-11: anchor the build-leg budget at build start; every
    # subprocess (via utils.run_process) is capped at what remains
    # and exhaustion is recorded, never a silent job hard-kill.
    run_budget.begin_build_run()
    app_name = getenv("APP_NAME")
    source   = getenv("SOURCE")

    if not app_name or not source:
        logging.error("❌ FATAL: APP_NAME and SOURCE environment variables must be set.")
        exit(1)

    # Determine target architectures from arch-config.json
    # arm64 is the primary target. If it cannot be built, the loop below
    # automatically retries universal once as a compatibility fallback.
    arches = ["arm64-v8a"]
    arch_config_path = Path("arch-config.json")

    if arch_config_path.exists():
        arch_config = json.loads(arch_config_path.read_text(encoding="utf-8"))
        if not isinstance(arch_config, list):
            logging.error(
                "arch-config.json must be a JSON array (got %s). "
                "Falling back to arm64-v8a build.",
                type(arch_config).__name__,
            )
        else:
            for entry in arch_config:
                if (
                    isinstance(entry, dict)
                    and entry.get("app_name") == app_name
                    and entry.get("source")   == source
                ):
                    configured = entry.get("arches") or entry.get("arch")
                    if isinstance(configured, str):
                        arches = [configured]
                    elif isinstance(configured, list) and configured:
                        arches = configured
                    break
    else:
        logging.warning("arch-config.json not found — prioritizing arm64-v8a.")

    # Validate configured arch strings at load time: a typo used to be
    # copied verbatim into per-arch state and then either rejected every
    # APK at the ABI gate or silently disabled library filtering.
    try:
        arches = [apk_validation.require_known_arch(arch) for arch in arches]
    except apk_validation.ApkValidationError as error:
        logging.error("❌ FATAL: %s", error)
        exit(1)

    built:  list[str] = []
    failed: list[str] = []
    build_queue = list(dict.fromkeys(arches))

    for arch in build_queue:
        _remaining = run_budget.build_remaining()
        if _remaining is not None and _remaining <= 0:
            category = run_budget.BuildBudgetExhausted.code
            summary = "build budget exhausted before starting this architecture"
            _write_failure_report(app_name, source, arch, category, summary)
            failed.append(arch)
            break
        logging.info("🔨 Building '%s' for %s…", app_name, arch)
        try:
            apk_path = run_build(app_name, source, arch)
            built.append(apk_path)
            _console_print(f"✅ Built {arch}: {Path(apk_path).name}")
            if arch == "universal" and "arm64-v8a" in failed:
                failed.remove("arm64-v8a")
                logging.warning(
                    "⚠️  arm64-v8a failed, but universal fallback succeeded."
                )
        except (SystemExit, Exception) as exc:
            if isinstance(exc, run_budget.BuildBudgetExhausted):
                category = exc.code
                summary = str(exc)
            elif isinstance(exc, BuildFailure):
                category = exc.category
                summary = exc.message
            else:
                category = "PATCH_APPLY_FAILED"
                summary = f"{type(exc).__name__}: {exc}"
                # Unexpected exceptions must keep their traceback: the bare
                # type name and message were not enough to locate the cause.
                tb_lines = traceback.format_exc().rstrip().splitlines()
                if tb_lines:
                    summary += "\n" + "\n".join(tb_lines[-8:])
            logging.error(
                "❌ Build failed for '%s' [%s]: %s",
                app_name,
                arch,
                exc,
                exc_info=(type(exc), exc, exc.__traceback__),
            )
            downloader.remove_apk_origin(app_name, arch)
            _remove_staged_base_apk(app_name, source, arch)
            _write_failure_report(app_name, source, arch, category, summary)
            failed.append(arch)
            if arch == "arm64-v8a" and "universal" not in build_queue:
                if category in ("APK_VALIDATION_FAILED", "APK_TOO_LARGE", run_budget.BuildBudgetExhausted.code):
                    # Retrying as universal cannot help: validation
                    # failures (identity, content loss, malformed
                    # output) are arch-independent, and the retry only
                    # re-downloaded and re-failed identically.
                    logging.warning(
                        "🛟 Not retrying '%s' as universal: %s is not an "
                        "architecture-availability failure.",
                        app_name,
                        category,
                    )
                else:
                    logging.warning(
                        "🛟 Retrying '%s' as universal after arm64-v8a failure.",
                        app_name,
                    )
                    build_queue.append("universal")

    _console_print(f"\n🎯 {len(built)} APK(s) built for '{app_name}':")
    for apk in built:
        _console_print(f"   📱 {Path(apk).name}")

    if failed:
        logging.error("❌ Failed architectures: %s", ", ".join(failed))
        exit(1)


if __name__ == "__main__":
    main()
