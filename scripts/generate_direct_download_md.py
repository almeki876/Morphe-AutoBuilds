"""Generate a compact Markdown catalog of the newest APK for every build target."""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

# The app/source display labels live in exactly one place:
# scripts/release_notes.py (APP_LABELS / SOURCE_LABELS).  This module
# used to mirror both tables, and the mirrors drifted (e.g. the
# catalog rendered "Proton Vpn" from its slug fallback while the
# release notes said "Proton VPN").  Import them instead; the repo
# root goes on sys.path first so this also works when the file is run
# as a plain script (``python3 scripts/generate_direct_download_md.py``,
# where sys.path[0] is scripts/), mirroring generate_obtainium_md.py.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scripts.release_notes import APP_LABELS, SOURCE_LABELS  # noqa: E402


# Build assets are named ``{app}-{arch}-{source}-v{version}.apk``
# (src/__main__.py), and no configured source slug contains a ``-v``
# segment, so the source group must stop at the FIRST ``-v``: a greedy
# source swallowed everything up to the last ``-v`` in the name, which
# misparsed assets whose version string itself ends in an arch suffix
# (Gboard: ``gboard-arm64-v8a-jason-v18.8.3...-release-arm64-v8a.apk``
# parsed as source ``jason-v18.8.3...-release-arm64``) and dropped them
# from the catalog as "unmatched".
ASSET_RE = re.compile(
    r"^(?P<app>.+?)-(?P<arch>universal|arm64-v8a|armeabi-v7a|x86_64|x86)-"
    r"(?P<source>.+?)-v(?P<version>.+)\.apk$",
    re.IGNORECASE,
)

RELEASES_URL = "https://github.com/almeki876/Morphe-AutoBuilds/releases"
JST = timezone(timedelta(hours=9), name="JST")

# Config legs superseded by an integrated build leg: their last
# standalone assets (2026-08) must not stay in the catalog next to
# the current integrated APK (2026-12-25 reinspection A-D4).
SUPERSEDED_TARGETS = {
    ("gboard", "adobo"),
    ("gboard", "morning-entree"),
    ("gboard", "rambler-enhancements"),
    ("gboard", "gboard-tweaks"),
    ("gboard", "encarnian"),
    ("mi-fitness", "d3vv3"),
}

ARCH_ORDER = {
    "universal": 0,
    "arm64-v8a": 1,
    "armeabi-v7a": 2,
    "x86_64": 3,
    "x86": 4,
}


@dataclass(frozen=True)
class ApkAsset:
    app: str
    arch: str
    source: str
    version: str
    name: str
    url: str
    release_tag: str = "latest"
    release_published_at: str = ""


def parse_asset(asset: dict, *, release_tag: str = "latest") -> ApkAsset | None:
    name = str(asset.get("name") or "")
    url = str(asset.get("browser_download_url") or "")
    if not name.lower().endswith(".apk") or not url:
        return None
    match = ASSET_RE.match(name)
    if not match:
        return None
    return ApkAsset(name=name, url=url, release_tag=release_tag, **match.groupdict())


def configured_target_order(
    config_path: Path = Path("my-patch-config.json"),
) -> list[tuple[str, str]]:
    """Return app/source identities in the same order used by the Obtainium catalog."""
    try:
        raw = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    entries = raw.get("patch_list") if isinstance(raw, dict) else None
    if not isinstance(entries, list):
        return []

    ordered: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for item in entries:
        if not isinstance(item, dict) or not item.get("app_name") or not item.get("source"):
            continue
        target = (str(item["app_name"]), str(item["source"]))
        if target not in seen:
            seen.add(target)
            ordered.append(target)
    return ordered


def configured_targets(config_path: Path = Path("my-patch-config.json")) -> set[tuple[str, str]]:
    """Return the current app/source identities that are allowed in the catalog."""
    return set(configured_target_order(config_path))


def _flatten_releases(payload: object) -> list[dict]:
    """Accept one release, a release list, or gh --paginate --slurp output."""
    if isinstance(payload, dict):
        return [payload]
    if not isinstance(payload, list):
        return []
    releases: list[dict] = []
    for item in payload:
        if isinstance(item, dict):
            releases.append(item)
        elif isinstance(item, list):
            releases.extend(value for value in item if isinstance(value, dict))
    return releases


def _release_timestamp(release: dict) -> str:
    return str(release.get("published_at") or release.get("created_at") or "")


def _format_release_timestamp(release: dict, *, unknown: str = "Unknown") -> str:
    timestamp = _release_timestamp(release)
    if not timestamp:
        return unknown
    try:
        parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    except ValueError:
        return timestamp
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(JST).strftime("%Y-%m-%d %H:%M JST")


def newest_assets(
    payload: object,
    *,
    targets: set[tuple[str, str]] | None = None,
) -> tuple[list[ApkAsset], list[dict], list[dict]]:
    """Return the newest known asset for each current app/source/arch identity."""
    releases = [release for release in _flatten_releases(payload) if not release.get("draft")]
    releases.sort(key=_release_timestamp, reverse=True)

    parsed_by_key: dict[tuple[str, str, str], ApkAsset] = {}
    unmatched_by_name: dict[str, dict] = {}
    for release_index, release in enumerate(releases):
        tag = str(release.get("tag_name") or "latest")
        for asset in release.get("assets") or []:
            if not isinstance(asset, dict):
                continue
            name = str(asset.get("name") or "")
            if not name.lower().endswith(".apk"):
                continue
            item = parse_asset(asset, release_tag=tag)
            if item is not None:
                item = ApkAsset(
                    app=item.app, arch=item.arch, source=item.source,
                    version=item.version, name=item.name, url=item.url,
                    release_tag=tag,
                    release_published_at=_release_timestamp(release),
                )
            if item is None or (item.app, item.source) in SUPERSEDED_TARGETS or (
                targets and (item.app, item.source) not in targets
            ):
                if release_index == 0:
                    unmatched_by_name.setdefault(name, asset)
                continue
            parsed_by_key.setdefault((item.app, item.source, item.arch), item)

    return list(parsed_by_key.values()), list(unmatched_by_name.values()), releases


def source_metadata(root: Path = Path("sources")) -> dict[str, tuple[str, str | None]]:
    metadata: dict[str, tuple[str, str | None]] = {}
    if not root.is_dir():
        return metadata
    for path in sorted(root.glob("*.json")):
        try:
            entries = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(entries, list) or not entries:
            continue
        first = entries[0] if isinstance(entries[0], dict) else {}
        output_name = str(first.get("name") or path.stem)
        repositories = [
            item for item in entries[1:]
            if isinstance(item, dict) and item.get("user") and item.get("repo")
        ]
        preferred = next(
            (item for item in repositories if "patch" in str(item["repo"]).lower()),
            repositories[-1] if repositories else None,
        )
        if preferred:
            if preferred.get("codeberg"):
                host = "codeberg.org"
            elif preferred.get("gitlab"):
                host = "gitlab.com"
            else:
                host = "github.com"
            url = f"https://{host}/{preferred['user']}/{preferred['repo']}"
        else:
            url = None
        metadata[output_name] = (SOURCE_LABELS.get(path.stem, output_name), url)
    return metadata


def _github_anchor(heading: str) -> str:
    """GitHub's heading-anchor slug (W3-05): lowercase, punctuation
    dropped (word characters -- including Japanese -- and hyphens
    kept), spaces become hyphens."""
    slug = heading.strip().lower()
    slug = re.sub(r"[^\w\- ]", "", slug, flags=re.UNICODE)
    return slug.replace(" ", "-")


def app_label(slug: str) -> str:
    if slug in APP_LABELS:
        return APP_LABELS[slug]
    return " ".join(part.upper() if len(part) <= 2 else part.capitalize() for part in slug.split("-"))


def load_exclusion_pairs(path: Path) -> set[tuple[str, str]]:
    """(app, source) pairs withheld by the VirusTotal gate, if recorded.

    Fail-closed (2026-12-25 reinspection D-02): a present but
    unreadable/corrupt exclusions file raises instead of silently
    cataloguing withheld legs as downloadable.  A missing file means
    no exclusions; the dummy empty-app record in the committed file
    is explicitly "no exclusions".
    """
    if not path.is_file():
        return set()
    from scripts import virustotal_gate

    pairs = set()
    for item in virustotal_gate.load_exclusions(path, strict=True):
        pair = (str(item.get("app_name") or ""),
                str(item.get("source") or ""))
        if pair[0] and pair[1]:
            pairs.add(pair)
    return pairs


def _asset_age(published_at: str, *, japanese: bool) -> str:
    """Human age of a catalog entry (HQ-M-60)."""
    if not published_at:
        return "日付不明" if japanese else "date unknown"
    try:
        parsed = datetime.fromisoformat(published_at.replace("Z", "+00:00"))
    except ValueError:
        return published_at
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    days = max(0, (datetime.now(timezone.utc) - parsed).days)
    return f"{days}日前" if japanese else f"{days} day(s) old"


def _asset_date(published_at: str) -> str:
    """JST calendar date of a release timestamp, or "" if unknown."""
    if not published_at:
        return ""
    try:
        parsed = datetime.fromisoformat(published_at.replace("Z", "+00:00"))
    except ValueError:
        return ""
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(JST).strftime("%Y-%m-%d")


def _is_stale_arch(item: ApkAsset, newest: ApkAsset) -> bool:
    """True when an arch asset lags the leg's newest by over 30 days."""
    try:
        mine = datetime.fromisoformat(
            item.release_published_at.replace("Z", "+00:00"))
        theirs = datetime.fromisoformat(
            newest.release_published_at.replace("Z", "+00:00"))
    except ValueError:
        return False
    return theirs - mine > timedelta(days=30)


def render(
    payload: object,
    *,
    source_root: Path = Path("sources"),
    config_path: Path = Path("my-patch-config.json"),
    language: str = "en",
    exclusions: set[tuple[str, str]] | None = None,
) -> str:
    if language not in {"en", "ja"}:
        raise ValueError(f"Unsupported language: {language}")

    japanese = language == "ja"
    target_order = configured_target_order(config_path)
    targets = set(target_order)
    parsed, _unmatched, releases = newest_assets(payload, targets=targets or None)
    metadata = source_metadata(source_root)

    language_links = (
        "[English](Morphe-AutoBuilds-Direct-Download.md) | 日本語"
        if japanese
        else "English | [日本語](Morphe-AutoBuilds-Direct-Download.ja.md)"
    )
    lines = [
        "# APK直リンク一覧" if japanese else "# Direct APK Download Links",
        "",
        language_links,
        "",
        f"- {'リリース一覧' if japanese else 'Releases'}: "
        f"[GitHub Releases]({RELEASES_URL})",
    ]
    if releases:
        date_label = "最終更新日時" if japanese else "Last updated"
        unknown = "不明" if japanese else "Unknown"
        lines.append(
            f"- {date_label}: {_format_release_timestamp(releases[0], unknown=unknown)}"
        )
    else:
        lines.append("- 最終更新日時: 不明" if japanese else "- Last updated: Unknown")
    # Architecture chooser, mirroring the READMEs' guidance so catalog
    # visitors do not have to leave the page to pick the right APK.
    lines.append("")
    if japanese:
        lines.extend(
            [
                "同じアプリに複数のアーキテクチャがある場合は、端末に合うものを選んでください。",
                "",
                "- `arm64-v8a` — 現在の一般的な Android 端末向け",
                "- `armeabi-v7a` — 一部の古い 32bit ARM 端末向け",
                "- `x86_64` / `x86` — 対応するエミュレーターや端末向け",
                "- `universal` — 複数アーキテクチャを含む汎用版",
                "",
                "分からない場合は、通常は `arm64-v8a`、用意されていなければ `universal` を選んでください。",
                "",
            ]
        )
    else:
        lines.extend(
            [
                "- `arm64-v8a` — most modern Android phones and tablets",
                "- `armeabi-v7a` — some older 32-bit ARM devices",
                "- `x86_64` / `x86` — compatible emulators or devices",
                "- `universal` — includes support for multiple architectures",
                "",
                "If you are unsure, use `arm64-v8a` when available, otherwise use `universal`.",
                "",
            ]
        )

    grouped: dict[str, dict[str, list[ApkAsset]]] = {}
    for item in parsed:
        grouped.setdefault(item.source, {}).setdefault(item.app, []).append(item)

    source_order: list[str] = []
    app_order: dict[str, list[str]] = {}
    for app, source in target_order:
        if source not in source_order:
            source_order.append(source)
        if app not in app_order.setdefault(source, []):
            app_order[source].append(app)

    for source in grouped:
        if source not in source_order:
            source_order.append(source)
            app_order[source] = list(grouped[source])

    ordered_apps_by_source: dict[str, list[str]] = {}
    for source in source_order:
        if source not in grouped:
            continue
        ordered = [app for app in app_order.get(source, []) if app in grouped[source]]
        ordered.extend(app for app in grouped[source] if app not in ordered)
        ordered_apps_by_source[source] = ordered

    # W3-05: an index up front -- the catalogs grew past the point
    # where scrolling to find one app is reasonable.
    if parsed:
        lines.append("## 索引" if japanese else "## Index")
        lines.append("")
        for source in source_order:
            if source not in ordered_apps_by_source:
                continue
            entries = ", ".join(
                f"[{app_label(app)}](#{_github_anchor(app_label(app))})"
                for app in ordered_apps_by_source[source]
            )
            lines.append(f"- {entries}")
        lines.append("")

    for source in source_order:
        if source not in grouped:
            continue
        label, source_url = metadata.get(source, (SOURCE_LABELS.get(source, source), None))
        lines.append(f"## [{label}]({source_url})" if source_url else f"## {label}")
        lines.append("")
        for app in ordered_apps_by_source[source]:
            assets = sorted(
                grouped[source][app],
                key=lambda item: (ARCH_ORDER.get(item.arch, 99), item.arch),
            )
            lines.extend([f"### {app_label(app)}", ""])
            # HQ-M-60: entry age + withheld state are visible, so an
            # old or gate-withheld APK is never mistaken for current.
            newest_item = max(
                assets, key=lambda item: item.release_published_at or ""
            )
            age = _asset_age(newest_item.release_published_at, japanese=japanese)
            if japanese:
                lines.extend([f"リリース `{newest_item.release_tag}`（{age}）", ""])
            else:
                lines.extend([f"Release `{newest_item.release_tag}` ({age})", ""])
            if (app, source) in (exclusions or set()):
                lines.extend(
                    [
                        "VirusTotalゲートで差し止め中のため配布していません。"
                        if japanese
                        else "Withheld by the VirusTotal gate; not distributed.",
                        "",
                    ]
                )
                continue
            # W3-05: the link text names the app, not just the arch --
            # a bare [arm64-v8a] is meaningless out of context (search
            # results, screen readers, copied links).  A-D4: it also
            # carries the asset's own version and release date.
            # Owner decision 2026-12-26: an arch build far older
            # than the leg's newest (>30 days) is dropped from the
            # catalog entirely, all of them -- the previous
            # "old/旧版" label still offered months-old secondary-
            # arch APKs (universal/arm64 builds no longer produced)
            # next to the current one.  The leg's newest asset is
            # never stale against itself, so a leg with no current
            # sibling keeps its only link.
            links = []
            for item in assets:
                if _is_stale_arch(item, newest_item):
                    continue
                label = f"{app_label(app)} ({item.arch}) v{item.version}"
                date = _asset_date(item.release_published_at)
                if date:
                    label += f" · {date}"
                links.append(f"[{label}]({item.url})")
            lines.extend([" · ".join(links), ""])

    if not parsed:
        message = (
            "現在ダウンロードできるAPKはありません。"
            if japanese
            else "No APKs are currently available for download."
        )
        lines.extend([message, ""])

    return "\n".join(lines).rstrip() + "\n"


def report_unmatched(payload: object, *, config_path: Path) -> list[dict]:
    """Return APK assets from the newest release the catalog cannot place.

    These used to be discarded silently (``render`` ignored the
    ``_unmatched`` return value), which is how built apps vanished
    from the catalog without any signal.  Callers must surface them.
    """
    targets = configured_targets(config_path)
    _parsed, unmatched, _releases = newest_assets(payload, targets=targets or None)
    for asset in unmatched:
        print(
            "::warning::Newest release APK asset is not in the direct-download "
            f"catalog: {asset.get('name')}",
            file=sys.stderr,
        )
    if unmatched:
        print(
            f"::warning::{len(unmatched)} newest-release APK asset(s) are "
            "unmatched; the catalog does not cover every built app.",
            file=sys.stderr,
        )
    return unmatched


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("release_json", nargs="?", default="release-history.json")
    parser.add_argument("--output", default="Morphe-AutoBuilds-Direct-Download.md")
    parser.add_argument("--config", default="my-patch-config.json")
    parser.add_argument("--language", choices=("en", "ja"), default="en")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="exit non-zero when a newest-release APK asset cannot be catalogued",
    )
    args = parser.parse_args()
    payload = json.loads(Path(args.release_json).read_text(encoding="utf-8"))
    unmatched = report_unmatched(payload, config_path=Path(args.config))
    exclusions = load_exclusion_pairs(Path("virustotal_exclusions.json"))
    Path(args.output).write_text(
        render(
            payload,
            config_path=Path(args.config),
            language=args.language,
            exclusions=exclusions,
        ),
        encoding="utf-8",
    )
    if args.strict and unmatched:
        print(
            f"error: {len(unmatched)} unmatched APK asset(s) in the newest release",
            file=sys.stderr,
        )
        raise SystemExit(1)


if __name__ == "__main__":
    main()
