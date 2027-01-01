"""Generate user-facing notes for APKs actually included in a release.

Source -> apps is derived from my-patch-config.json using the same selection
inputs as scripts/prepare_matrix.py. In CI, successful artifact directories are
authoritative so failed jobs and their internal diagnostics never appear in the
public release notes.

When this module runs inside the create-release job, it also generates and
commits the persistent release-details tree *before* the GitHub Release is
created.  That makes every app/detail link valid from the first moment the
Release is published instead of relying on a second workflow to edit notes
later.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import quote
from zoneinfo import ZoneInfo

from scripts import virustotal_gate
from scripts.virustotal_report import (
    TOLERATED_VERDICT,
    derive_verdict,
    is_passing_verdict,
    tolerated_engines,
)


MAX_RELEASE_NOTES_LENGTH = 120_000

SOURCE_LABELS = {
    "morphe": "Morphe",
    "revanced-anddea": "Anddea",
    "lavinhoque33": "lavinhoque33",
    "rushiranpise": "rushiranpise",
    "rushiranpise-universal": "rushiranpise universal",
    "hoomans": "arandomhooman",
    "mwbra130": "mwbra130",
    "rookie": "RookieEnough",
    "durgesh0505": "durgesh0505",
    "icysymmetra": "icysymmetra",
    "ajstrick81": "ajstrick81",
    "ajstrick81-clone": "ajstrick81 (Clone)",
    "andrewliang25": "andrewliang25",
    "semicoloncolonel": "semicoloncolonel",
    "amfakh": "amfakh",
    "gindoki19": "ginDoki19",
    "heval": "heval99",
    "docbt": "docbt",
    "v4n1x": "V4n1X",
    "rimixyz": "rimixyz",
    "fluffy": "rabilrbl",
    "quantro": "Quantro100",
    "lain": "kiraio-moe",
    "jason": "jasonwu1994",
    "adobo": "jkennethcarino",
    "morning-entree": "Entree3k",
    "rambler-enhancements": "abotmaker",
    "gboard-tweaks": "leverageinventions",
    "encarnian": "encarnian",
    "pixelboard": "Akshayykadam",
    "panta": "nanbeimerco",
    "gboard-samsung": "vortexnode",
    "bholey": "BholeyKaBhakt",
    "paresh": "Paresh-Maheshwari",
    "dh6k": "dh6k",
    "shaun-the-sheep-patches": "shaun-the-sheep-patches",
    "hxreborn": "hxreborn",
    "nekogryphou": "NekoGryphou",
    "callmebeyonder": "callMeBeyonder",
    "d3vv3": "d3vv3",
}

APP_LABELS = {
    "1-1-1-1": "1.1.1.1",
    "accubattery": "AccuBattery",
    "adguard": "AdGuard",
    "adobe-acrobat": "Adobe Acrobat",
    "adobe-scan": "Adobe Scan",
    "alarmy": "Alarmy",
    "aliexpress": "AliExpress",
    "amazon-music": "Amazon Music",
    "amazon-shopping": "Amazon Shopping",
    "audio-editor": "Audio Editor",
    "bitwarden": "Bitwarden",
    "booking": "Booking",
    "brave": "Brave",
    "brave-beta": "Brave Beta",
    "brave-nightly": "Brave Nightly",
    "call-recorder": "Call Recorder",
    "camscanner": "CamScanner",
    "castplugin-musicolet": "Musicolet Cast Plugin",
    "chatgpt": "ChatGPT",
    "claude": "Claude",
    "countdown-widget": "Countdown Widget",
    "crunchyroll": "Crunchyroll",
    "discord": "Discord",
    "disney-plus": "Disney+",
    "duolingo": "Duolingo",
    "excel": "Excel",
    "facebook-lite": "Facebook Lite",
    "ffmpeg-media-encoder": "FFmpeg Media Encoder",
    "file-manager": "File Manager",
    "fing": "Fing",
    "foldersync": "FolderSync",
    "gboard": "Gboard",
    "github": "GitHub",
    "gmail": "Gmail",
    "google-maps": "Google Maps",
    "google-news": "Google News",
    "google-photos": "Google Photos",
    "google-recorder": "Google Recorder",
    "ibs_paint": "ibis Paint X",
    "icon-packer": "Icon Packer",
    "ilovepdf": "iLovePDF",
    "inshot": "InShot",
    "instagram": "Instagram",
    "kahoot": "Kahoot!",
    "kinemaster": "KineMaster",
    "kinestop": "KineStop",
    "lightroom": "Lightroom Mobile",
    "line": "LINE",
    "locket": "Locket Widget",
    "mega": "MEGA",
    "messenger": "Messenger",
    "mi-fitness": "Mi Fitness",
    "musicolet": "Musicolet",
    "netflix-ninja": "Netflix",
    "ninja-vpn": "Ninja VPN",
    "nova": "Nova Launcher",
    "photomath": "Photomath",
    "photoshop-mix": "Adobe Photoshop Mix",
    "pixiv": "Pixiv",
    "poweramp": "Poweramp",
    "prime-video": "Prime Video",
    "prime-video-android-tv": "Prime Video (Android TV)",
    "proton-mail": "Proton Mail",
    "proton-vpn": "Proton VPN",
    "reddit": "Reddit",
    "sd-maid-se": "SD Maid SE",
    "slack": "Slack",
    "sleep-as-android": "Sleep as Android",
    "smart_launcher": "Smart Launcher",
    "smartnews": "SmartNews",
    "soundcloud": "SoundCloud",
    "spotify": "Spotify",
    "speedtest": "Speedtest",
    "tasker": "Tasker",
    "threads": "Threads",
    "tiktok": "TikTok",
    "timetree": "TimeTree",
    "tumblr": "Tumblr",
    "twitch": "Twitch",
    "twitch-android-tv": "Twitch (Android TV)",
    "twitter": "X (Twitter)",
    "viber": "Viber",
    "video-to-mp3": "Video to MP3",
    "windscribe-vpn": "Windscribe VPN",
    "windy": "Windy",
    "word": "Word",
    "wps-office": "WPS Office",
    "xodo": "Xodo",
    "xrecorder": "XRecorder",
    "yahoo-transit": "Yahoo! Transit",
    "youtube": "YouTube",
    "youtube-music": "YouTube Music",
    "yuucho-ninsho": "ゆうちょ認証",
    "yuucho-tsucho": "ゆうちょ通帳",
    "zalo": "Zalo",
}

def _truthy(value: object) -> bool:
    return str(value or "").strip().casefold() == "true"


def _csv(value: object) -> set[str]:
    return {
        part.strip()
        for part in str(value or "").split(",")
        if part.strip()
    }


def _load_event_inputs() -> dict[str, object]:
    path_value = os.environ.get("GITHUB_EVENT_PATH", "").strip()
    if not path_value:
        return {}
    try:
        payload = json.loads(Path(path_value).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        print(f"release_notes: could not read GitHub event payload: {error}", file=sys.stderr)
        return {}
    inputs = payload.get("inputs")
    return inputs if isinstance(inputs, dict) else {}


def _successful_release_matrix() -> list[dict]:
    """Return successful CI matrix entries.

    HQ-C-16: an absent/empty ``EXPECTED_MATRIX`` must mirror
    ``scripts/prepare_matrix.py``, whose no-selection result is an
    *empty* matrix — never "every enabled app in the config".  The
    old ``None`` return let :func:`render` fall back to the full
    config, so apps that were never built could be listed as
    included.
    """
    raw = os.environ.get("EXPECTED_MATRIX", "").strip()
    if not raw:
        return []
    expected = json.loads(raw)
    if not isinstance(expected, list):
        raise ValueError("EXPECTED_MATRIX must be a JSON array")

    artifact_root = Path(os.environ.get("ARTIFACT_ROOT", "all-apks"))
    successful: list[dict] = []
    for item in expected:
        if (
            not isinstance(item, dict)
            or not item.get("app_name")
            or not item.get("source")
        ):
            continue
        artifact = artifact_root / f"apk-{item['app_name']}-{item['source']}"
        if artifact.is_dir() and any(artifact.rglob("*.apk")):
            successful.append(item)
    return successful


def _load_patch_config(path: Path | None = None) -> list[dict]:
    config_path = path or Path(
        os.environ.get("PATCH_CONFIG_PATH", "my-patch-config.json")
    )
    data = json.loads(config_path.read_text(encoding="utf-8"))
    items = data.get("patch_list", [])
    if not isinstance(items, list):
        raise ValueError("my-patch-config.json: patch_list must be an array")
    return [
        item
        for item in items
        if isinstance(item, dict)
        and item.get("enabled", True) is not False
        and item.get("skip_build", False) is not True
        and item.get("app_name")
        and item.get("source")
    ]


def _source_url(source: str) -> str:
    """Build the upstream patch-source URL from sources/<source>.json.

    HQ-L-30: the URL must name the patch bundle that was actually
    used, verified against the sources-file convention the downloader
    applies (``src/downloader.py``): the repo records are, in order,
    ``[CLI, patch bundle, ...]``.  The old code took the *last* repo
    record unverified, so an auxiliary record appended to a sources
    file would silently become the attribution link, and a file with
    only a CLI record would attribute the CLI repo as the patch
    source.  The bundle record is the second repo record; with fewer
    than two there is no verified bundle and no URL is emitted.
    """
    path = Path("sources") / f"{source}.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        print(f"release_notes: could not read source file {path}: {error}", file=sys.stderr)
        return ""

    if not isinstance(data, list):
        return ""

    repo_records = [
        item
        for item in data
        if isinstance(item, dict) and item.get("user") and item.get("repo")
    ]
    if len(repo_records) < 2:
        return ""
    repo_record = repo_records[1]

    user = str(repo_record["user"])
    repo = str(repo_record["repo"])
    if repo_record.get("codeberg"):
        return f"https://codeberg.org/{user}/{repo}"
    if repo_record.get("gitlab"):
        return f"https://gitlab.com/{user}/{repo}"
    return f"https://github.com/{user}/{repo}"


GBOARD_SOURCES = (
    "jason", "adobo", "morning-entree", "rambler-enhancements",
    "gboard-tweaks", "encarnian",
)
GBOARD_SOURCE_LABEL = (
    "jasonwu1994 + jkennethcarino + Entree3k + abotmaker + "
    "leverageinventions + encarnian"
)
MULTI_SOURCE_GROUPS = {
    "gboard": (GBOARD_SOURCES, GBOARD_SOURCE_LABEL),
    "mi-fitness": (("callmebeyonder", "d3vv3"), "callMeBeyonder + d3vv3"),
}


def _collapse_gboard_multi_source(
    items: list[dict], all_items: list[dict]
) -> list[dict]:
    """Mirror ``prepare_matrix.collapse_gboard_multi_source`` (HQ-M-47).

    Multi-source apps build one chained APK whose matrix identity is
    the primary entry; the notes must show that one integrated entry,
    not split rows.
    """
    result = list(items)
    for app, (sources, label) in MULTI_SOURCE_GROUPS.items():
        selected = [
            item for item in result
            if item.get("app_name") == app and item.get("source") in sources
        ]
        if not selected:
            continue
        primary = next(
            (
                item for item in all_items
                if item.get("app_name") == app
                and item.get("source") == sources[0]
            ),
            None,
        )
        if primary is None:
            raise RuntimeError(
                f"{app} multi-source build requires the {sources[0]} config entry"
            )
        integrated = dict(primary)
        integrated["patch_sources"] = list(sources)
        integrated["source_label"] = label
        result = [
            item for item in result
            if not (
                item.get("app_name") == app and item.get("source") in sources
            )
        ] + [integrated]
    return result


def _resolved_source_filter(items: list[dict]) -> list[dict]:
    """Mirror prepare_matrix's RESOLVED_SOURCES filtering (HQ-M-47).

    Apps whose patch source did not resolve are excluded, exactly as
    the build matrix excludes them.  An unparseable value fails
    closed (raises), as in prepare_matrix — it must never degrade to
    "include everything".
    """
    resolved_env = (
        os.environ.get("RESOLVED_SOURCES", "").strip()
        or os.environ.get("SOURCE_TAGS_JSON", "").strip()
    )
    if not resolved_env:
        return items
    parsed = json.loads(resolved_env)
    if isinstance(parsed, dict):
        available = set(parsed.keys())
    elif isinstance(parsed, list):
        available = set(parsed)
    else:
        raise ValueError(
            "resolved sources must be a JSON object or array, "
            f"got {type(parsed).__name__}"
        )
    filtered = []
    for item in items:
        patch_sources = item.get("patch_sources")
        if patch_sources:
            is_available = all(s in available for s in patch_sources)
        else:
            is_available = item.get("source") in available
        if is_available:
            filtered.append(item)
    return filtered


def _requested_matrix(items: list[dict], inputs: dict[str, object]) -> list[dict]:
    """Mirror the high-level selection modes in scripts/prepare_matrix.py."""
    build_all = _truthy(inputs.get("build_all_sources"))
    updated_sources = _csv(inputs.get("updated_sources"))
    updated_apps = _csv(inputs.get("updated_apps"))

    if build_all:
        selected = list(items)
    elif updated_sources or updated_apps:
        selected = [
            item for item in items
            if (
                str(item["source"]) in updated_sources
                or str(item["app_name"]) in updated_apps
            )
        ]
    else:
        # HQ-C-16: prepare_matrix's no-selection result is an empty
        # matrix, not "all enabled apps".
        selected = []

    selected = _collapse_gboard_multi_source(selected, items)
    return _resolved_source_filter(selected)


def _app_label(app: str) -> str:
    """Display label for an app (HQ-L-29).

    Registered apps use ``APP_LABELS``; unregistered apps get a
    prettified form of the slug — the raw internal slug itself is
    never published.
    """
    if app in APP_LABELS:
        return APP_LABELS[app]
    pretty = " ".join(
        part for part in app.replace("_", "-").split("-") if part
    )
    return pretty.title() if pretty else app


def _source_cell(source: str, url: str) -> str:
    label = SOURCE_LABELS.get(source, source)
    return f"[{label}]({url})" if url else label


def _readme_url() -> str:
    repository = os.environ.get(
        "GITHUB_REPOSITORY", "almeki876/Morphe-AutoBuilds"
    ).strip()
    return f"https://github.com/{repository}#readme"


def _item_verdict(item: dict) -> str:
    """One scan result's verdict for display, recomputed (HQ-M-44).

    The verdict is always recomputed from the counts via
    :func:`derive_verdict` — the stored string is never displayed,
    because a stale stored ``"clean"`` next to malicious counts
    would contradict the gate, which recomputes.  Unparseable
    counts yield ``"unknown"``.
    """
    count_keys = (
        "malicious", "suspicious", "harmless", "undetected",
        "failure", "timeout",
    )
    counts: dict[str, int] = {}
    for key in count_keys:
        value = item.get(key)
        if value is None:
            if key in ("malicious", "suspicious"):
                return "unknown"
            counts[key] = 0
            continue
        # HQ2 #3: no int() truncation of float/bool/string counts.
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            return "unknown"
        counts[key] = value
    engines = item.get("engines")
    if engines is not None and not isinstance(engines, dict):
        return "unknown"
    try:
        return derive_verdict(
            malicious=counts["malicious"],
            suspicious=counts["suspicious"],
            harmless=counts["harmless"],
            undetected=counts["undetected"],
            engines=engines if isinstance(engines, dict) else None,
            failure=counts["failure"],
            timeout=counts["timeout"],
        )
    except (TypeError, ValueError):
        return "unknown"


# HQ-M-75: clean-tolerated is a passing verdict distinct from clean;
# it must rank above clean and below unknown/unsafe.
_VERDICT_SEVERITY = {"clean": 0, TOLERATED_VERDICT: 1, "unknown": 2, "unsafe": 3}


def _vt_pair_verdicts(
    pairs: list[tuple[str, str]],
    base_payload: dict | None,
    tag: str = "",
) -> dict[tuple[str, str], str]:
    """``{(app, source): verdict}`` for the shipped pairs (E7-U5).

    Verdicts come from the base-APK scan only: patched APKs are not
    VirusTotal-inspected (owner decision 2026-12-11).  A pair with
    no base-scan result is ``"not scanned"``.  When several files
    of a pair were scanned, the worst verdict wins.
    """

    def _worse(current: str, candidate: str) -> str:
        if _VERDICT_SEVERITY.get(candidate, 2) > _VERDICT_SEVERITY.get(
            current, 2
        ):
            return candidate
        return current

    base = base_payload if isinstance(base_payload, dict) else {}
    base_results = base.get("results") or []
    verdicts: dict[tuple[str, str], str] = {}
    for app, source in pairs:
        verdict = None
        for item in base_results:
            if not isinstance(item, dict):
                continue
            if not virustotal_gate.file_matches_pair(
                str(item.get("file") or ""), app, source
            ):
                continue
            candidate = _item_verdict(item)
            verdict = (
                candidate
                if verdict is None
                else _worse(verdict, candidate)
            )
        verdicts[(app, source)] = verdict or "not scanned"
    return verdicts


def _vt_pair_tolerated_details(
    pairs: list[tuple[str, str]],
    base_payload: dict | None,
    tag: str = "",
) -> dict[tuple[str, str], tuple[list[str], int]]:
    """Tolerated-detection details per pair (HQ-M-75).

    ``{pair: (engine names, tolerated detection count)}`` for pairs
    whose displayed verdict is ``clean-tolerated``, taken from the
    base-APK report that produced the verdict.
    """
    verdicts = _vt_pair_verdicts(pairs, base_payload, tag)
    details: dict[tuple[str, str], tuple[list[str], int]] = {}
    if not isinstance(base_payload, dict):
        return details
    for item in base_payload.get("results") or []:
        if not isinstance(item, dict):
            continue
        pair = next(
            (
                candidate
                for candidate in pairs
                if virustotal_gate.file_matches_pair(
                    str(item.get("file") or ""),
                    candidate[0],
                    candidate[1],
                )
            ),
            None,
        )
        if pair is None or verdicts.get(pair) != TOLERATED_VERDICT:
            continue
        if _item_verdict(item) != TOLERATED_VERDICT:
            continue
        engines = item.get("engines")
        names, count = details.get(pair, ([], 0))
        merged = sorted(set(names) | set(tolerated_engines(
            engines if isinstance(engines, dict) else None
        )))
        try:
            malicious = int(item.get("malicious") or 0)
        except (TypeError, ValueError):
            malicious = 0
        details[pair] = (merged, count + malicious)
    return details


def _verdict_display(
    verdict: str,
    tolerated: tuple[list[str], int] | None,
) -> str:
    """User-facing verdict text (HQ-M-75).

    ``clean-tolerated`` is never shown bare: it carries the engine
    name(s), the tolerated detection count, and a plain explanation
    that the app still ships.
    """
    if verdict == TOLERATED_VERDICT:
        names, count = tolerated or ([], 1)
        engine_text = ", ".join(names) if names else "low-confidence engine"
        noun = "detection" if count == 1 else "detections"
        return (
            f"clean-tolerated ({count} tolerated low-confidence "
            f"{noun}: {engine_text}; counted as passing, the app "
            "is included)"
        )
    return verdict


def _vt_verdict_lines(
    pairs: list[tuple[str, str]],
    *,
    tag: str,
    repository: str,
    base_payload: dict | None,
) -> list[str]:
    """Per-app VirusTotal verdicts for the release body (E7-U5).

    One line per shipped app/source variant, linking to that variant's
    ``virustotal.md`` in the release-details tree.  Without a
    repository slug there is no link target, so the line is plain text.
    """
    verdicts = _vt_pair_verdicts(pairs, base_payload, tag)
    tolerated = _vt_pair_tolerated_details(pairs, base_payload, tag)
    ordered = sorted(
        pairs,
        key=lambda pair: (
            _app_label(pair[0]).casefold(),
            SOURCE_LABELS.get(pair[1], pair[1]).casefold(),
        ),
    )
    multi_source = {
        app
        for app, _ in pairs
        if sum(1 for other, _ in pairs if other == app) > 1
    }
    lines = ["", "## VirusTotal (app verdicts)", ""]
    for app, source in ordered:
        label = _app_label(app)
        if app in multi_source:
            label = f"{label} ({SOURCE_LABELS.get(source, source)})"
        verdict = _verdict_display(
            verdicts[(app, source)], tolerated.get((app, source))
        )
        if repository and tag:
            path = "/".join(
                quote(part)
                for part in (
                    "release-details",
                    tag,
                    "apps",
                    app,
                    "variants",
                    source,
                    "virustotal.md",
                )
            )
            url = f"https://github.com/{repository}/blob/main/{path}"
            lines.append(f"- {label}: {verdict} — [details]({url})")
        else:
            lines.append(f"- {label}: {verdict}")
    return lines


def _recorded_app_versions(path: Path) -> dict:
    """Previous recorded version per app, from ``last-tags.json``.

    The ``apk_<app>`` anchors are what check_apk_versions.py compares
    against, and save_successful_state.py advances them only *after*
    publication, so at notes time they still describe the state
    before this run.  Unreadable files and unparseable values are
    treated as "not recorded" — the transition table omits what it
    cannot state truthfully (W3-02).
    """
    from src.versioning import parse_candidate

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        print(f"release_notes: could not read recorded versions {path}: {error}", file=sys.stderr)
        return {}
    if not isinstance(data, dict):
        return {}
    recorded = {}
    for key, value in data.items():
        if not key.startswith("apk_"):
            continue
        candidate = parse_candidate(str(value or ""))
        if candidate is not None:
            recorded[key[len("apk_"):]] = candidate
    return recorded


def _built_app_versions(root: Path) -> dict:
    """Version each (app, source) pair was built on, from base manifests.

    The download legs record the base APK's own version name and
    versionCode in ``manifest.json`` (W1-05) — the same manifests
    save_successful_state.py trusts when advancing the recorded
    anchors.  A pair whose manifests disagree (one source built on
    two versions in a single run) has no single truthful "current"
    value and is omitted rather than guessed.
    """
    from src.versioning import VersionCandidate

    identities: dict[tuple[str, str], set[tuple[str, str | None]]] = {}
    if root.is_dir():
        for path in sorted(root.rglob("manifest.json")):
            try:
                manifest = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if not isinstance(manifest, dict):
                continue
            app = str(manifest.get("app_name") or "")
            source = str(manifest.get("source") or "")
            version = str(manifest.get("version") or "").strip()
            if not app or not source or not version:
                continue
            code = str(manifest.get("version_code") or "").strip()
            identities.setdefault((app, source), set()).add(
                (version, code if code.isdigit() else None)
            )
    built = {}
    for pair, values in identities.items():
        if len(values) == 1:
            name, code = next(iter(values))
            built[pair] = VersionCandidate(name=name, code=code)
    return built


def _identity_text(candidate) -> str:
    """``name`` plus the versionCode in parentheses when known."""
    if candidate.code:
        return f"{candidate.name} ({candidate.code})"
    return candidate.name


def _version_transition_lines(
    pairs: list[tuple[str, str]],
    *,
    base_inputs: Path,
    last_tags: Path,
) -> list[str]:
    """From -> to version transitions for this release (W3-02).

    Legislative ruling (さき, 2026-12-10): the build-time body
    carries the transitions, amending the pre-ruling contract that
    kept this body version-free.  A pair appears only when both
    sides are known — the previous recorded anchor and the version
    this run actually built — and the two differ; anything else
    would fabricate or pad the table.
    """
    from src.versioning import classify_release_change

    recorded = _recorded_app_versions(last_tags)
    built = _built_app_versions(base_inputs)
    rows = []
    for app, source in pairs:
        previous = recorded.get(app)
        current = built.get((app, source))
        if previous is None or current is None:
            continue
        if classify_release_change(previous, current) == "unchanged":
            continue
        rows.append((app, source, previous, current))
    if not rows:
        return []
    rows.sort(
        key=lambda row: (
            APP_LABELS.get(row[0], row[0]).casefold(),
            SOURCE_LABELS.get(row[1], row[1]).casefold(),
        )
    )
    lines = [
        "",
        "## Version changes",
        "",
        "| App | Patch source | From | To |",
        "| --- | --- | --- | --- |",
    ]
    for app, source, previous, current in rows:
        lines.append(
            f"| {_app_label(app)} | "
            f"{SOURCE_LABELS.get(source, source)} | "
            f"`{_identity_text(previous)}` | `{_identity_text(current)}` |"
        )
    return lines


def _converted_exclusion_files(item: object) -> list[str]:
    """APK filenames of a legacy converted exclusion record.

    Records converted from the old sha256sum format (HQ-H-18)
    carry no app/source pair -- only the withheld filenames in
    ``apk_files`` and a ``Converted from sha256sum-format``
    reason.  They are a legitimate legacy shape, not corruption:
    the notes name the files in the excluded table (counted as
    withheld) instead of raising.  Anything else without a pair
    -- no filenames, or no conversion marker -- stays malformed.
    """
    if not isinstance(item, dict):
        return []
    if str(item.get("app_name") or "") or str(item.get("source") or ""):
        return []
    if not str(item.get("reason") or "").startswith(
        "Converted from sha256sum-format"
    ):
        return []
    files = item.get("apk_files")
    if not isinstance(files, list):
        return []
    return [name for name in files if isinstance(name, str) and name]


def _exclusion_records() -> list[dict]:
    """Exclusion records for this release, failing loud (HQ-H-28).

    A *missing* exclusions file legitimately means "the gate has
    not written one yet" and yields no exclusions.  A file that
    exists but is unreadable, corrupt, or malformed must raise —
    collapsing it to zero exclusions would list apps the gate
    withheld as included.  A file recorded for a *different*
    release is ignored (AO-SCR-02), which is a distinguishable,
    legitimate state, not a read failure.
    """
    path = virustotal_gate.DEFAULT_EXCLUSIONS_PATH
    if not path.is_file():
        return []
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise RuntimeError(
            f"VirusTotal exclusions file {path} is unreadable: {error}"
        ) from error
    if not isinstance(payload, dict):
        raise RuntimeError(
            f"VirusTotal exclusions file {path} is not a JSON object."
        )
    expected_tag = os.environ.get("RELEASE_TAG", "").strip()
    if expected_tag:
        recorded = str(payload.get("release_tag") or "")
        if recorded != expected_tag:
            print(
                f"::warning::Ignoring exclusions file {path}: it "
                f"belongs to release {recorded or '<unknown>'}, not "
                f"{expected_tag}.",
                flush=True,
            )
            return []
    items = payload.get("exclusions")
    if not isinstance(items, list):
        raise RuntimeError(
            f"VirusTotal exclusions file {path} has no exclusions list."
        )
    # PDCA P-26/P-57: a malformed element must not be silently
    # dropped — dropping it would list a withheld pair as included
    # (or omit it from the excluded table entirely).
    for item in items:
        if _converted_exclusion_files(item):
            continue
        if (
            not isinstance(item, dict)
            or not str(item.get("app_name") or "")
            or not str(item.get("source") or "")
        ):
            raise RuntimeError(
                f"VirusTotal exclusions file {path} has a malformed "
                f"exclusion record: {item!r}"
            )
    return items


def _reconcile_exclusion_records(
    path: Path | None = None,
    expected_tag: str = "",
) -> list[dict]:
    """Legs excluded by create-release reconciliation (PDCA P-26).

    Notes are generated before ``create_release`` reconciles the
    draft against the actual assets, so a leg dropped there used to
    stay in the Included table with no asset behind it.  When a
    reconcile-exclusions file is present (written by the publish
    path, or supplied on a notes regeneration), those pairs are
    removed from Included and named in their own section.  A
    malformed file raises, like the VT exclusions file.
    """
    if path is None:
        path = Path(
            os.environ.get(
                "RECONCILE_EXCLUSIONS_PATH", "reconcile_exclusions.json"
            )
        )
    if not path.is_file():
        return []
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise RuntimeError(
            f"Reconcile exclusions file {path} is unreadable: {error}"
        ) from error
    if isinstance(payload, dict):
        expected_tag = (
            expected_tag or os.environ.get("RELEASE_TAG", "")
        ).strip()
        recorded = str(payload.get("release_tag") or "")
        if expected_tag and recorded and recorded != expected_tag:
            print(
                f"::warning::Ignoring reconcile exclusions file {path}: "
                f"it belongs to release {recorded}, not {expected_tag}.",
                flush=True,
            )
            return []
        items = payload.get("exclusions")
    else:
        items = payload
    if not isinstance(items, list):
        raise RuntimeError(
            f"Reconcile exclusions file {path} has no exclusions list."
        )
    for item in items:
        if (
            not isinstance(item, dict)
            or not str(item.get("app_name") or "")
            or not str(item.get("source") or "")
        ):
            raise RuntimeError(
                f"Reconcile exclusions file {path} has a malformed "
                f"exclusion record: {item!r}"
            )
    return items


def _failed_build_legs(
    build_results: Path = Path("build-results"),
) -> list[dict]:
    """Build reports that did not succeed (PDCA P-26).

    On a resume publish the failed legs have no draft bundle, so
    they vanished from the notes entirely.  Any report present in
    the workspace with a non-success status is named as not
    included instead of being under-reported.
    """
    if not build_results.is_dir():
        return []
    legs: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for path in sorted(build_results.rglob("*.json")):
        try:
            report = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(report, dict):
            continue
        app = str(report.get("app_name") or "")
        source = str(report.get("source") or "")
        status = str(report.get("status") or "")
        if not app or not source or not status or status == "success":
            continue
        if (app, source) in seen:
            continue
        seen.add((app, source))
        legs.append({"app_name": app, "source": source, "status": status})
    return legs


def _excluded_pairs() -> set[tuple[str, str]]:
    # Bind the exclusions file to the release being generated
    # (AO-SCR-02): a file recorded for another release must not
    # withhold (or fail to withhold) this release's apps.
    return {
        (str(item.get("app_name") or ""), str(item.get("source") or ""))
        for item in _exclusion_records()
        if str(item.get("app_name") or "")
        and str(item.get("source") or "")
    }


def _normalize_selected(selected: list[dict]) -> list[dict]:
    """Collapse multi-source apps to the single primary identity.

    The CI matrix is already collapsed by prepare_matrix, but a
    config-derived selection is not; either way the notes show one
    integrated entry per multi-source app.
    """
    result = list(selected)
    for app, (sources, label) in MULTI_SOURCE_GROUPS.items():
        group = [
            item for item in result
            if str(item.get("app_name")) == app
            and (
                str(item.get("source")) in sources
                or item.get("patch_sources")
            )
        ]
        if not group:
            continue
        rest = [item for item in result if item not in group]
        base = next(
            (item for item in group if str(item.get("source")) == sources[0]),
            group[0],
        )
        integrated = dict(base)
        integrated["app_name"] = app
        integrated["source"] = sources[0]
        integrated["patch_sources"] = list(sources)
        integrated["source_label"] = label
        result = rest + [integrated]
    return result


def render(
    vt_results: Path = Path("virustotal_base_results.json"),
    base_inputs: Path = Path("base-apk-inputs"),
    last_tags: Path = Path("last-tags.json"),
    build_results: Path = Path("build-results"),
) -> str:
    # HQ-C-16: the successful CI matrix is authoritative; with no
    # EXPECTED_MATRIX it is empty (prepare_matrix parity), never a
    # fallback to every enabled config app.
    selected = _normalize_selected(_successful_release_matrix())

    tag = _release_tag_from_previous_step()
    base_payload = virustotal_gate.load_report(vt_results)

    records_list = _exclusion_records()
    excluded = {
        (str(item.get("app_name") or ""), str(item.get("source") or ""))
        for item in records_list
        if str(item.get("app_name") or "")
        and str(item.get("source") or "")
    }
    # Legacy converted records (no pair) still count as withheld:
    # their filenames join the excluded table below.
    converted_files = sorted(
        {
            name
            for item in records_list
            for name in _converted_exclusion_files(item)
        }
    )
    reconcile_list = _reconcile_exclusion_records()
    reconcile_excluded = {
        (str(item.get("app_name") or ""), str(item.get("source") or ""))
        for item in reconcile_list
    }
    # PDCA P-26: the excluded table is built from the exclusions
    # file itself, not from matrix∩artifact — a pair the gate
    # withheld via its report (outside the matrix, or with no
    # artifact) still belongs in the table.  Reconcile exclusions
    # likewise remove pairs from Included so the notes match the
    # published asset set.
    withheld_pairs = sorted(excluded)
    selected = [
        item
        for item in selected
        if (str(item["app_name"]), str(item["source"]))
        not in excluded | reconcile_excluded
    ]
    included_pairs = {
        (str(item["app_name"]), str(item["source"])) for item in selected
    }
    failed_legs = [
        leg
        for leg in _failed_build_legs(build_results)
        if (leg["app_name"], leg["source"])
        not in included_pairs | excluded | reconcile_excluded
    ]

    pairs = sorted(
        {(str(item["app_name"]), str(item["source"])) for item in selected}
    )
    built_versions = _built_app_versions(base_inputs)

    # HQ-L-29: one row per app/source pair, with the version this
    # run built, and prettified labels for unregistered apps.
    lines = [
        "## Included APKs",
        "",
        "| App | Version | Patch source |",
        "| --- | --- | --- |",
    ]
    if not pairs:
        # HQ-L-28: an empty release must say it is empty.
        lines.extend(["", "This release is empty: no APKs are included."])
    for app, source in sorted(
        pairs,
        key=lambda pair: (
            _app_label(pair[0]).casefold(),
            SOURCE_LABELS.get(pair[1], pair[1]).casefold(),
        ),
    ):
        item = next(
            item
            for item in selected
            if str(item["app_name"]) == app and str(item["source"]) == source
        )
        if item.get("patch_sources"):
            source_cell = item.get("source_label") or GBOARD_SOURCE_LABEL
        else:
            source_cell = _source_cell(source, _source_url(source))
        version = built_versions.get((app, source))
        version_text = f"`{_identity_text(version)}`" if version else "Unknown"
        lines.append(f"| {_app_label(app)} | {version_text} | {source_cell} |")

    # From -> to version transitions (W3-02, legislative ruling
    # 2026-12-10): pairs whose recorded anchor and built version are
    # both known and differ.  Omitted entirely when no pair qualifies.
    lines.extend(
        _version_transition_lines(
            pairs, base_inputs=base_inputs, last_tags=last_tags
        )
    )

    if any(source == "revanced-anddea" for _app, source in pairs):
        lines.extend([
            "",
            "> **Anddea legs moved to the Reseam patcher** "
            "(upstream v5 bundles are `.reseam`). The signing key "
            "is unchanged (re-signed with the same public keystore), "
            "so RVA / RVA Music update in place; no reinstall is "
            "needed. Settings backups: old `.txt` backups are still "
            "accepted, new backups are `.json`.",
            "> Anddea版はReseamパッチャーへ移行しました。署名鍵は"
            "従来と同じため上書き更新できます（再インストール不要）。"
            "設定バックアップは旧.txtも読み込め、新形式は.jsonです。",
        ])

    # Per-app verdicts (E7-U5): one line per shipped variant, with a
    # link to that variant's virustotal.md once the details tree is
    # committed.  The reports are read from the workspace when present;
    # without them every line honestly says "not scanned".
    lines.extend(
        _vt_verdict_lines(
            pairs,
            tag=tag,
            repository=os.environ.get("GITHUB_REPOSITORY", "").strip(),
            base_payload=base_payload,
        )
    )

    if withheld_pairs or converted_files:
        lines.extend(
            [
                "",
                "## Excluded by VirusTotal scan",
                "",
                "The apps below were built successfully but withheld from "
                "this release because the VirusTotal scan of the base APK "
                "did not return a passing verdict (clean or "
                "clean-tolerated). Patched APKs are not re-inspected.",
                "",
                "| Apps | Patch source | Verdict |",
                "| --- | --- | --- |",
            ]
        )
        records = {
            (str(item.get("app_name") or ""), str(item.get("source") or "")): item
            for item in records_list
        }
        withheld_grouped: dict[str, list[str]] = defaultdict(list)
        for app, source in withheld_pairs:
            withheld_grouped[source].append(app)
        for source in sorted(
            withheld_grouped,
            key=lambda key: SOURCE_LABELS.get(key, key).casefold(),
        ):
            apps = sorted(
                withheld_grouped[source],
                key=lambda app: _app_label(app).casefold(),
            )
            url = _source_url(source)
            apps_text = ", ".join(_app_label(app) for app in apps)
            verdicts = ", ".join(
                sorted(
                    {
                        str(
                            records.get((app, source), {}).get("verdict")
                            or "unknown"
                        )
                        for app in apps
                    }
                )
            )
            lines.append(
                f"| {apps_text} | {_source_cell(source, url)} | {verdicts} |"
            )
        for filename in converted_files:
            # No app/source pair survives in a converted legacy
            # record; name the withheld file itself.
            lines.append(f"| `{filename}` | Unknown | excluded |")

    if reconcile_list:
        lines.extend(
            [
                "",
                "## Excluded during release reconciliation",
                "",
                "The apps below were removed while reconciling the "
                "draft against the actual release assets, so they are "
                "not part of this release.",
                "",
                "| Apps | Patch source | Reason |",
                "| --- | --- | --- |",
            ]
        )
        reconcile_grouped: dict[str, list[dict]] = defaultdict(list)
        for item in reconcile_list:
            reconcile_grouped[str(item["source"])].append(item)
        for source in sorted(
            reconcile_grouped,
            key=lambda key: SOURCE_LABELS.get(key, key).casefold(),
        ):
            items = sorted(
                reconcile_grouped[source],
                key=lambda item: _app_label(str(item["app_name"])).casefold(),
            )
            apps_text = ", ".join(
                _app_label(str(item["app_name"])) for item in items
            )
            reasons = ", ".join(
                sorted(
                    {
                        str(item.get("reason") or "asset reconciliation")
                        for item in items
                    }
                )
            )
            lines.append(
                f"| {apps_text} | {_source_cell(source, _source_url(source))} "
                f"| {reasons} |"
            )

    if failed_legs:
        lines.extend(
            [
                "",
                "## Not included in this release",
                "",
                "The builds below did not succeed, so they are not "
                "part of this release.",
                "",
                "| Apps | Patch source | Status |",
                "| --- | --- | --- |",
            ]
        )
        failed_grouped: dict[str, list[dict]] = defaultdict(list)
        for leg in failed_legs:
            failed_grouped[leg["source"]].append(leg)
        for source in sorted(
            failed_grouped,
            key=lambda key: SOURCE_LABELS.get(key, key).casefold(),
        ):
            items = sorted(
                failed_grouped[source],
                key=lambda leg: _app_label(leg["app_name"]).casefold(),
            )
            apps_text = ", ".join(_app_label(leg["app_name"]) for leg in items)
            statuses = ", ".join(sorted({leg["status"] for leg in items}))
            lines.append(
                f"| {apps_text} | {_source_cell(source, _source_url(source))} "
                f"| {statuses} |"
            )

    lines.extend(["", f"[Details]({_readme_url()})"])
    return "\n".join(lines) + "\n"


def _fit_release_notes(text: str) -> str:
    if len(text) <= MAX_RELEASE_NOTES_LENGTH:
        return text
    suffix = (
        "\n\n"
        "[Additional release details omitted to fit GitHub's release-notes limit.]"
        "\n"
    )
    return text[: MAX_RELEASE_NOTES_LENGTH - len(suffix)] + suffix


def _release_ci_inputs_available() -> bool:
    return (
        _truthy(os.environ.get("GITHUB_ACTIONS"))
        and Path("all-apks").is_dir()
        and Path("build-results").is_dir()
        and Path("virustotal_base_results.json").is_file()
    )


def _release_tag_from_previous_step() -> str:
    """Resolve the tag produced by the immediately preceding Actions step.

    build.yml writes ``release_tag=...`` to that step's GITHUB_OUTPUT.  Runner
    command files normally remain beside the current step's command file for
    the duration of the job, so inspect them first.  RELEASE_TAG remains an
    explicit override for tests/manual callers.  The JST clock is only a final
    fallback and uses the exact same format as build.yml.
    """
    explicit = os.environ.get("RELEASE_TAG", "").strip()
    if explicit:
        return explicit

    output_file = os.environ.get("GITHUB_OUTPUT", "").strip()
    if output_file:
        parent = Path(output_file).parent
        try:
            candidates = sorted(parent.glob("set_output_*"), key=lambda p: p.stat().st_mtime, reverse=True)
        except OSError:
            candidates = []
        for candidate in candidates:
            try:
                for line in candidate.read_text(encoding="utf-8", errors="replace").splitlines():
                    if line.startswith("release_tag="):
                        value = line.split("=", 1)[1].strip()
                        if value:
                            return value
            except OSError:
                continue

    return datetime.now(ZoneInfo("Asia/Tokyo")).strftime("%Y.%m.%d.%H%M")


def _temporarily_overlay_source_tags() -> bytes | None:
    """Make release detail source tags match the tags resolved in this run."""
    path = Path("last-tags.json")
    try:
        original = path.read_bytes()
        data = json.loads(original.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        print(f"release_notes: could not read {path} for source-tag overlay: {error}", file=sys.stderr)
        return None
    if not isinstance(data, dict):
        return original

    try:
        mappings = json.loads(os.environ.get("SOURCE_TAGS_JSON", "{}"))
    except json.JSONDecodeError:
        mappings = {}
    if not isinstance(mappings, dict):
        mappings = {}
    changed = False
    for key, raw_value in mappings.items():
        value = str(raw_value).strip()
        if not value:
            continue
        if data.get(key) != value:
            data[key] = value
            changed = True
    if changed:
        path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return original


def _restore_source_tags(original: bytes | None) -> None:
    if original is not None:
        Path("last-tags.json").write_bytes(original)


def _commit_release_details(release_dir: Path, release_tag: str) -> None:
    """Commit detail pages before ``gh release create`` consumes the notes."""
    subprocess.run(["git", "config", "user.name", "github-actions[bot]"], check=True)
    subprocess.run(
        [
            "git",
            "config",
            "user.email",
            "41898282+github-actions[bot]@users.noreply.github.com",
        ],
        check=True,
    )
    subprocess.run(["git", "add", "--", str(release_dir)], check=True)
    diff = subprocess.run(["git", "diff", "--cached", "--quiet"], check=False)
    if diff.returncode == 0:
        return
    if diff.returncode != 1:
        raise subprocess.CalledProcessError(diff.returncode, diff.args)

    subprocess.run(
        ["git", "commit", "-m", f"docs: archive build details for {release_tag} [skip ci]"],
        check=True,
    )
    # --autostash: the VirusTotal gate rewrites the tracked
    # virustotal_exclusions.json in this workspace before the notes
    # step, so the tree always carries an unstaged change here and a
    # plain rebase refuses to start ("cannot pull with rebase: You
    # have unstaged changes", run 48690970459).  Autostash parks that
    # change across the rebase and restores it for the publish and
    # persist steps that read it; it is not part of this commit.
    # PDCA P-53/P-90: the create-release job is outside the
    # main-branch-push group, so a concurrent catalog/state/manual
    # push can reject this push.  Retry with a fresh rebase instead
    # of losing the details archive silently (the step's
    # continue-on-error used to swallow exactly this failure).
    last_error: subprocess.CalledProcessError | None = None
    for attempt in range(3):
        subprocess.run(
            ["git", "pull", "--rebase", "--autostash", "origin", "main"],
            check=True,
        )
        try:
            subprocess.run(["git", "push", "origin", "HEAD:main"], check=True)
            return
        except subprocess.CalledProcessError as error:
            last_error = error
            print(
                f"::warning::Release details push attempt {attempt + 1} "
                "was rejected; rebasing and retrying.",
                flush=True,
            )
    assert last_error is not None
    raise last_error


def _generate_and_publish_release_details(
    output: Path,
    vt_results: Path = Path("virustotal_base_results.json"),
) -> bool:
    if not _release_ci_inputs_available():
        return False

    # Import lazily: generate_release_details imports APP_LABELS/SOURCE_LABELS
    # from this module, so importing it at module import time would be circular.
    from scripts import generate_release_details

    release_tag = _release_tag_from_previous_step()
    repository = os.environ.get(
        "GITHUB_REPOSITORY", "almeki876/Morphe-AutoBuilds"
    ).strip()
    server = os.environ.get("GITHUB_SERVER_URL", "https://github.com").rstrip("/")
    run_id = os.environ.get("GITHUB_RUN_ID", "").strip()
    run_url = f"{server}/{repository}/actions/runs/{run_id}" if run_id else ""

    args = SimpleNamespace(
        tag=release_tag,
        repository=repository,
        run_url=run_url,
        build_results=Path("build-results"),
        # create-release does not separately download download-status artifacts;
        # build diagnostics remain available through the Actions run link.
        download_results=Path("download-results"),
        # Every successful apk-* artifact already contains
        # build-metadata/apk-sources.json, so provenance can be reconstructed
        # without a second artifact-download phase.
        base_inputs=Path("all-apks"),
        virustotal=vt_results,
        virustotal_exclusions=virustotal_gate.DEFAULT_EXCLUSIONS_PATH,
        output_root=Path("release-details"),
        release_notes=output,
    )

    original_tags = _temporarily_overlay_source_tags()
    try:
        release_dir, notes = generate_release_details.generate(args)
    finally:
        _restore_source_tags(original_tags)

    # Fit after the linked notes have been generated.
    notes.write_text(_fit_release_notes(notes.read_text(encoding="utf-8")), encoding="utf-8")
    _commit_release_details(release_dir, release_tag)
    print(f"Release details committed before Release publication: {release_dir}")
    return True


def _apply_virustotal_gate() -> None:
    """Withhold VT-flagged apps from release-apks before notes are written.

    Runs only in the create-release job (where the merged VirusTotal report
    and the downloaded artifacts exist).  create_release.py re-enforces the
    same gate immediately before publishing, so this early pass exists to
    keep the generated notes and details consistent with what is uploaded.
    """
    if not _release_ci_inputs_available():
        return
    successful = _successful_release_matrix()
    if not successful:
        return
    pairs = [
        (str(item["app_name"]), str(item["source"])) for item in successful
    ]
    payload = virustotal_gate.load_report(Path("virustotal_base_results.json"))
    base_inputs = Path("base-apk-inputs")
    if (
        payload is None
        # HQ2 #5/#6: the early gate applies the identical
        # provenance and manifest rules as create-release; notes
        # must never describe a pair as shipping that the final
        # gate will withhold for missing/mixed provenance or a
        # partial/defective manifest set.
        or virustotal_gate.provenance_mismatch(
            payload, _release_tag_from_previous_step()
        )
        or not base_inputs.is_dir()
        or virustotal_gate.base_manifest_problems(base_inputs)
        or not virustotal_gate.expected_base_files(base_inputs)
    ):
        exclusions = virustotal_gate.unknown_exclusions(pairs)
    else:
        # Same expected-file enumeration as the create-release gate
        # (C5-03): the notes must reflect the same decision.
        exclusions = virustotal_gate.compute_exclusions(
            payload,
            pairs,
            expected_files=virustotal_gate.expected_base_files(base_inputs),
            expected_hashes=virustotal_gate.expected_base_hashes(base_inputs),
        )
    virustotal_gate.apply_exclusions(
        exclusions,
        artifact_root=Path("all-apks"),
        release_dir=Path("release-apks"),
        exclusions_path=virustotal_gate.DEFAULT_EXCLUSIONS_PATH,
        release_tag=_release_tag_from_previous_step(),
    )


def write_fallback_notes(output: Path, reason: str) -> None:
    """Write explicit fallback notes after a generation failure.

    PDCA P-53: notes generation used to fail silently
    (continue-on-error with no later check), so a release could
    publish with fallback notes that looked like the real thing.
    The fallback text now says what happened, in the notes
    themselves, and the workflow step that calls this also emits
    an ::error:: annotation.
    """
    notice = (
        "## Release notes unavailable\n\n"
        "The detailed release notes could not be generated for this "
        f"release ({reason}). The APK assets in this release are "
        "unaffected; see the workflow run for the failure.\n"
    )
    existing = ""
    if output.is_file():
        existing = output.read_text(encoding="utf-8", errors="replace")
    if "Release notes unavailable" in existing:
        return
    output.write_text(
        _fit_release_notes(notice + ("\n" + existing if existing else "")),
        encoding="utf-8",
    )


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        description="Generate user-facing release notes."
    )
    parser.add_argument(
        "--vt-results",
        type=Path,
        default=Path("virustotal_base_results.json"),
        help="merged base-APK VirusTotal report (default: %(default)s)",
    )
    # Programmatic callers (tests) pass nothing and get the defaults;
    # the CLI entry point below passes sys.argv[1:] explicitly, so
    # running under pytest never inherits pytest's own argv.
    args = parser.parse_args(argv if argv is not None else [])
    output = Path(os.environ.get("RELEASE_NOTES_PATH", "release_notes.md"))

    # Record the resolved source tags next to the notes so
    # create_release can attach them to the draft: a later resume
    # has no SOURCE_TAGS_JSON of its own, and without this record
    # its notes/details silently used the then-current
    # last-tags.json instead of the tags actually built (PDCA
    # batch-3 residual).
    try:
        mappings = json.loads(os.environ.get("SOURCE_TAGS_JSON", "{}"))
    except json.JSONDecodeError:
        mappings = {}
    if isinstance(mappings, dict) and mappings:
        Path("source-tags.json").write_text(
            json.dumps(mappings, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )

    _apply_virustotal_gate()

    if _generate_and_publish_release_details(output, args.vt_results):
        print(f"Linked release notes generated: {output}")
        return

    # Local/tests/fallback behavior stays compatible with the previous notes
    # generator when release artifacts are not present.
    output.write_text(
        _fit_release_notes(render(args.vt_results)),
        encoding="utf-8",
    )
    print(f"Release notes generated: {output}")


if __name__ == "__main__":
    main(sys.argv[1:])
