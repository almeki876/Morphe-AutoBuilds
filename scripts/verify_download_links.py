"""Verify the download-link catalogs against the real release history.

Stage D of the links/Obtainium audit (2026-12-09): until now nothing
checked the generated catalogs after generation — the refresh paths
transcribed API URLs unverified and committed any diff.  This script
closes that gap inside the workflow (the repository is private, so an
external liveness check cannot distinguish a dead link from the auth
wall):

- Drift: the Direct (EN/JA), Obtainium Markdown and bulk-import JSON
  catalogs must equal a fresh regeneration from the release history
  and the patch configuration.  With ``--repair`` the regenerated
  files are written back (the workflow commits them); without it,
  drift is reported as a problem.
- Simulation: every Obtainium entry's APK filter is applied to the
  asset names of the full release history, the way the client would.
  An entry matching nothing, or matching another target's APKs, is a
  problem regeneration cannot fix.
- Coverage: APK assets in the newest release that the direct-download
  generator cannot place (its ``_unmatched`` set) are problems, so a
  built app can never again vanish from the catalog silently.

Exit code is 0 when everything is consistent (after repair, if
requested) and 2 when problems remain; the optional ``--report``
file lists them for the workflow to attach to an issue.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scripts.generate_direct_download_md import (
    configured_target_order,
    configured_targets,
    newest_assets,
    parse_asset,
    render as render_direct,
    _flatten_releases,
)
from scripts.generate_obtainium_md import (
    IMPORT_DIR,
    _entry_filter,
    _filter_target,
    parse_catalog,
    render as render_obtainium,
    render_import_files,
)

DIRECT_EN = Path("Morphe-AutoBuilds-Direct-Download.md")
DIRECT_JA = Path("Morphe-AutoBuilds-Direct-Download.ja.md")
OBTAINIUM_MD = Path("Morphe-AutoBuilds-Obtainium.md")
CONFIG = Path("my-patch-config.json")
SOURCES = Path("sources")


class Problems:
    def __init__(self) -> None:
        self.items: list[str] = []

    def add(self, message: str) -> None:
        self.items.append(message)

    def __bool__(self) -> bool:
        return bool(self.items)

    def render_markdown(self) -> str:
        lines = ["# Download-link verification problems", ""]
        lines.extend(f"- {item}" for item in self.items)
        return "\n".join(lines) + "\n"


def _read(path: Path) -> str | None:
    return path.read_text(encoding="utf-8") if path.is_file() else None


def _check_direct(root: Path, releases: list[dict], repair: bool, problems: Problems) -> None:
    for path, language in ((DIRECT_EN, "en"), (DIRECT_JA, "ja")):
        expected = render_direct(
            releases,
            source_root=root / SOURCES,
            config_path=root / CONFIG,
            language=language,
        )
        current = _read(root / path)
        if current == expected:
            continue
        if repair:
            (root / path).write_text(expected, encoding="utf-8")
            print(f"Repaired drift in {path}.")
        else:
            problems.add(f"{path} differs from a fresh regeneration (drift).")


def _check_obtainium(root: Path, repair: bool, problems: Problems) -> str | None:
    current = _read(root / OBTAINIUM_MD)
    if current is None:
        problems.add(f"{OBTAINIUM_MD} is missing.")
        return None
    files = render_import_files(
        current,
        output_name=OBTAINIUM_MD.name,
        config_path=root / CONFIG,
        source_root=root / SOURCES,
    )
    for relative, expected in files.items():
        path = root / relative
        if _read(path) == expected:
            continue
        if repair:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(expected, encoding="utf-8")
            print(f"Repaired drift in {relative}.")
        else:
            problems.add(f"{relative} differs from a fresh regeneration (drift).")
    # Subset files the generator no longer produces are stale drift.
    import_dir = root / IMPORT_DIR
    if import_dir.is_dir():
        expected_names = {
            Path(relative).name for relative in files if relative.startswith(str(IMPORT_DIR))
        }
        for stale in sorted(import_dir.glob("obtainium-apps-*.json")):
            if stale.name in expected_names:
                continue
            if repair:
                stale.unlink()
                print(f"Removed stale subset {stale}.")
            else:
                problems.add(f"{stale} is a stale subset file (drift).")
    return files[OBTAINIUM_MD.name]


def _simulate_obtainium(
    catalog_text: str, releases: list[dict], root: Path, problems: Problems
) -> None:
    targets = configured_target_order(root / CONFIG)
    asset_names = [
        str(asset.get("name") or "")
        for release in releases
        for asset in release.get("assets") or []
        if isinstance(asset, dict)
    ]
    _header, sections = parse_catalog(catalog_text)
    for section in sections:
        for entry in section["entries"]:
            filt = _entry_filter(entry["payload"])
            target = _filter_target(filt, targets)
            label = entry["name"]
            if target is None:
                problems.add(
                    f"Obtainium entry '{label}' has a filter that matches no "
                    f"configured target: {filt}"
                )
                continue
            try:
                pattern = re.compile(filt)
            except re.error as error:
                problems.add(f"Obtainium entry '{label}' filter does not compile: {error}")
                continue
            matched = [name for name in asset_names if pattern.search(name)]
            if not matched:
                problems.add(
                    f"Obtainium entry '{label}' ({target[0]}/{target[1]}) matches "
                    "no asset in the release history; the registration would "
                    "never find an update."
                )
                continue
            for name in matched:
                parsed = parse_asset({"name": name, "browser_download_url": "x"})
                if parsed is None or (parsed.app, parsed.source) != target:
                    problems.add(
                        f"Obtainium entry '{label}' ({target[0]}/{target[1]}) "
                        f"also matches another target's asset: {name}"
                    )
                    break


def _check_unmatched(releases: list[dict], root: Path, problems: Problems) -> None:
    targets = configured_targets(root / CONFIG)
    _parsed, unmatched, _releases = newest_assets(releases, targets=targets or None)
    for asset in unmatched:
        problems.add(
            "Newest release APK asset is not covered by the direct-download "
            f"catalog: {asset.get('name')} (fix the asset naming or the "
            "patch configuration; regeneration cannot place it)."
        )


def verify(root: Path, history_payload: object, *, repair: bool) -> Problems:
    problems = Problems()
    releases = [r for r in _flatten_releases(history_payload) if not r.get("draft")]
    _check_direct(root, releases, repair, problems)
    catalog_text = _check_obtainium(root, repair, problems)
    if catalog_text is not None:
        _simulate_obtainium(catalog_text, releases, root, problems)
    _check_unmatched(releases, root, problems)
    return problems


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--history", default="release-history.json")
    parser.add_argument("--root", default=".")
    parser.add_argument(
        "--repair",
        action="store_true",
        help="rewrite drifted catalogs from the release history",
    )
    parser.add_argument("--report", default=None, help="write a problem report here")
    args = parser.parse_args()

    root = Path(args.root)
    payload = json.loads((root / args.history).read_text(encoding="utf-8"))
    problems = verify(root, payload, repair=args.repair)
    if problems:
        print(f"Verification found {len(problems.items)} problem(s):")
        for item in problems.items:
            print(f" - {item}")
        if args.report:
            Path(args.report).write_text(problems.render_markdown(), encoding="utf-8")
        return 2
    print("Download-link catalogs verified: no drift, all filters match, "
          "newest release fully covered.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
