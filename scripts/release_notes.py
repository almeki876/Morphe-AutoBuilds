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
    "bholey": "BholeyKaBhakt",
    "paresh": "Paresh-Maheshwari",
    "dh6k": "dh6k",
    "shaun-the-sheep-patches": "shaun-the-sheep-patches",
    "hxreborn": "hxreborn",
    "nekogryphou": "NekoGryphou",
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
    "ffmpeg-media-encoder": "FFmpeg Media Encoder",
    "file-manager": "File Manager",
    "fing": "Fing",
    "foldersync": "FolderSync",
    "gboard": "Gboard",
    "github": "GitHub",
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
    "mega": "MEGA",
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
    if repo_record.get("gitlab"):
        return f"https://gitlab.com/{user}/{repo}"
    return f"https://github.com/{user}/{repo}"


GBOARD_SOURCES = ("jason", "adobo", "morning-entree")
GBOARD_SOURCE_LABEL = "jasonwu1994 + jkennethcarino + Entree3k"


def _collapse_gboard_multi_source(
    items: list[dict], all_items: list[dict]
) -> list[dict]:
    """Mirror ``prepare_matrix.collapse_gboard_multi_source`` (HQ-M-47).

    Gboard's three patch sources build one chained APK whose matrix
    identity is the jason entry; the notes must show that one
    integrated entry, not three split rows.
    """
    selected = [
        item
        for item in items
        if item.get("app_name") == "gboard"
        and item.get("source") in GBOARD_SOURCES
    ]
    if not selected:
        return items
    jason = next(
        (
            item
            for item in all_items
            if item.get("app_name") == "gboard" and item.get("source") == "jason"
        ),
        None,
    )
    if jason is None:
        raise RuntimeError(
            "Gboard multi-source build requires the jason config entry"
        )
    integrated = dict(jason)
    integrated["patch_sources"] = list(GBOARD_SOURCES)
    integrated["source_label"] = GBOARD_SOURCE_LABEL
    return [
        item
        for item in items
        if not (
            item.get("app_name") == "gboard"
            and item.get("source") in GBOARD_SOURCES
        )
    ] + [integrated]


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


def _final_report_usable(final_payload: dict | None, tag: str) -> bool:
    """Whether a final-scan report is evidence for *this* release.

    HQ-M-43 (fail closed): provenance must be present and its
    ``release_tag`` must be non-empty and equal to this release's
    tag.  Unknown provenance is *not* trusted — a leftover report
    from a previous release must not drive this release's verdicts.
    """
    if not isinstance(final_payload, dict):
        return False
    provenance = final_payload.get("provenance")
    if not isinstance(provenance, dict):
        return False
    recorded = str(provenance.get("release_tag") or "")
    return bool(recorded) and bool(tag) and recorded == tag


def _final_scan_coverage(
    final_payload: dict | None = None, tag: str = ""
) -> str:
    """Whether this release's final (patched) APKs were VT-scanned.

    Returns ``"scanned"``, ``"not-scanned"``, ``"unknown"`` or
    ``"requested-unavailable"``.  W2-31/W3-08: the notes must state
    the coverage explicitly, because the "Included APKs" heading
    alone implies the patched APKs themselves were scanned, while
    the gate that always runs covers only the base APK.

    HQ-C-17: a "scanned" claim requires the actual final report,
    usable for this release (HQ-M-43) — the ``FINAL_VT_SCAN``
    workflow input alone is not evidence the scan's report reached
    these notes.  HQ-L-25: a report-download failure
    (``FINAL_REPORT_DOWNLOAD_FAILED``) is surfaced as
    ``"requested-unavailable"``, never silently degraded.
    """
    raw = os.environ.get("FINAL_VT_SCAN", "").strip().lower()
    if raw == "false":
        return "not-scanned"
    if _truthy(os.environ.get("FINAL_REPORT_DOWNLOAD_FAILED")):
        return "requested-unavailable"
    if _final_report_usable(final_payload, tag):
        return "scanned"
    if raw == "true":
        return "requested-unavailable"
    return "unknown"


def _coverage_lines(
    pairs: list[tuple[str, str]],
    *,
    tag: str = "",
    base_payload: dict | None = None,
    final_payload: dict | None = None,
    final_gate_status: str = "pre-gate",
) -> list[str]:
    """Coverage statement reflecting the *actual* reports (HQ-C-17).

    The base-gate pass claim is made only when a base report exists
    and every shipped pair's recomputed base verdict passes; with no
    report the notes say so instead of contradicting the per-app
    "not scanned" lines in the same body.
    """
    coverage = _final_scan_coverage(final_payload, tag)
    lines = ["", "## VirusTotal coverage", ""]
    if not pairs:
        lines.append(
            "No apps are included in this release, so no VirusTotal "
            "gate result applies."
        )
    elif base_payload is None:
        lines.append(
            "No VirusTotal report for the unpatched base APKs is "
            "available to these notes, so the base-APK gate result "
            "is not recorded here; the per-app verdicts below state "
            "what was actually scanned."
        )
    else:
        base_verdicts = _vt_pair_verdicts(pairs, base_payload, None, tag)
        if all(is_passing_verdict(v) for v in base_verdicts.values()):
            lines.append(
                "Every app listed above passed the VirusTotal gate "
                "on its unpatched base APK."
            )
        else:
            lines.append(
                "Not every app listed above has a passing VirusTotal "
                "result on its unpatched base APK; see the per-app "
                "verdicts below."
            )
    if coverage == "scanned":
        lines.append(
            "The final (patched) APKs in this release were also "
            "scanned with VirusTotal before publication, and any app "
            "whose final APK did not return a passing verdict was "
            "withheld."
        )
    elif coverage == "not-scanned":
        lines.append(
            "The final (patched) APKs in this release were **not** "
            "scanned with VirusTotal; only their base APKs were "
            "scanned. Inclusion in this release does not mean the "
            "patched APK itself was scanned."
        )
    elif coverage == "requested-unavailable":
        lines.append(
            "The final (patched) APK VirusTotal scan was requested, "
            "but its report could not be downloaded or was not "
            "usable for this release, so these notes cannot state "
            "the final-APK coverage; the per-app verdicts below "
            "fall back to the base-APK scan and may differ from the "
            "final gate's outcome."
        )
    else:
        lines.append(
            "This release's notes do not record whether the final "
            "(patched) APKs were scanned with VirusTotal."
        )
    # HQ-C-08 (notes side): the final gate runs after these notes
    # are rendered in the workflow, so say plainly whether the
    # included set already reflects its outcome.
    if final_gate_status == "reflected":
        lines.append(
            "Final-gate status: reflected — the included set above "
            "already reflects the final VirusTotal gate outcome."
        )
    elif coverage != "not-scanned":
        lines.append(
            "Final-gate status: pre-gate — these notes are rendered "
            "before the final VirusTotal gate runs; its outcome is "
            "recorded in virustotal_exclusions.json and may withhold "
            "additional apps."
        )
    return lines


# HQ-M-75: clean-tolerated is a passing verdict distinct from clean;
# it must rank above clean (a tolerated detection is more
# informative than plain clean) and below unknown/unsafe.
_VERDICT_SEVERITY = {"clean": 0, TOLERATED_VERDICT: 1, "unknown": 2, "unsafe": 3}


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
            counts[key] = 0
            continue
        try:
            counts[key] = int(value)
        except (TypeError, ValueError):
            return "unknown"
    engines = item.get("engines")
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


def _vt_pair_verdicts(
    pairs: list[tuple[str, str]],
    base_payload: dict | None,
    final_payload: dict | None,
    tag: str,
) -> dict[tuple[str, str], str]:
    """``{(app, source): verdict}`` for the shipped pairs (E7-U5).

    The final (patched-APK) scan wins where it has a result for the
    pair, else the base scan; a pair with a result in neither is
    ``"not scanned"``.  When several files of a pair were scanned, the
    worst verdict wins.  A final report whose provenance names a
    different release tag is not evidence for this release (same rule
    as the coverage statement) and is ignored.
    """

    def _worse(current: str, candidate: str) -> str:
        if _VERDICT_SEVERITY.get(candidate, 2) > _VERDICT_SEVERITY.get(
            current, 2
        ):
            return candidate
        return current

    final_by_pair: dict[tuple[str, str], str] = {}
    final = final_payload if isinstance(final_payload, dict) else {}
    # HQ-M-43: unknown provenance is not trusted (fail closed).
    final_usable = _final_report_usable(final_payload, tag)
    if final_usable:
        for item in final.get("results") or []:
            if not isinstance(item, dict):
                continue
            pair = virustotal_gate.final_file_pair(str(item.get("file") or ""))
            if pair is None:
                continue
            verdict = _item_verdict(item)
            if pair in final_by_pair:
                final_by_pair[pair] = _worse(final_by_pair[pair], verdict)
            else:
                final_by_pair[pair] = verdict

    base = base_payload if isinstance(base_payload, dict) else {}
    base_results = base.get("results") or []
    verdicts: dict[tuple[str, str], str] = {}
    for app, source in pairs:
        verdict = final_by_pair.get((app, source))
        if verdict is None:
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
    final_payload: dict | None,
    tag: str,
) -> dict[tuple[str, str], tuple[list[str], int]]:
    """Tolerated-detection details per pair (HQ-M-75).

    ``{pair: (engine names, tolerated detection count)}`` for pairs
    whose displayed verdict is ``clean-tolerated``, taken from the
    same report (final wins, else base) that produced the verdict.
    """
    verdicts = _vt_pair_verdicts(pairs, base_payload, final_payload, tag)
    details: dict[tuple[str, str], tuple[list[str], int]] = {}

    def _collect(payload: dict | None, *, final: bool) -> None:
        if not isinstance(payload, dict):
            return
        if final and not _final_report_usable(payload, tag):
            return
        for item in payload.get("results") or []:
            if not isinstance(item, dict):
                continue
            if final:
                pair = virustotal_gate.final_file_pair(
                    str(item.get("file") or "")
                )
            else:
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

    _collect(base_payload, final=False)
    final_details: dict[tuple[str, str], tuple[list[str], int]] = {}
    if _final_report_usable(final_payload, tag):
        saved = details
        details = final_details
        _collect(final_payload, final=True)
        for pair, value in saved.items():
            details.setdefault(pair, value)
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
    final_payload: dict | None,
) -> list[str]:
    """Per-app VirusTotal verdicts for the release body (E7-U5).

    One line per shipped app/source variant, linking to that variant's
    ``virustotal.md`` in the release-details tree.  Without a
    repository slug there is no link target, so the line is plain text.
    """
    verdicts = _vt_pair_verdicts(pairs, base_payload, final_payload, tag)
    tolerated = _vt_pair_tolerated_details(
        pairs, base_payload, final_payload, tag
    )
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
    return [item for item in items if isinstance(item, dict)]


def _excluded_pairs() -> set[tuple[str, str]]:
    # Bind the exclusions file to the release being generated
    # (AO-SCR-02): a file recorded for another release must not
    # withhold (or fail to withhold) this release's apps.
    return {
        (str(item.get("app_name") or ""), str(item.get("source") or ""))
        for item in _exclusion_records()
    }


def _final_gate_outcome(
    pairs: list[tuple[str, str]],
    final_payload: dict | None,
    tag: str,
) -> tuple[set[tuple[str, str]], dict[tuple[str, str], str], str]:
    """Final-gate outcome as far as the notes can know it (HQ-C-08).

    Returns ``(withheld_pairs, verdict_by_pair, status)``.  The
    workflow renders these notes *before* ``create_release`` runs
    the final gate, so:

    * an explicit ``FINAL_GATE_EXCLUSIONS`` env value (a JSON array
      of ``{"app_name", "source"}`` objects) is authoritative when
      the workflow provides it;
    * otherwise, when the final scan ran (``FINAL_VT_SCAN=true``)
      and a usable final report is present, the gate's own rule is
      applied here — a pair whose recomputed final verdict does not
      pass, or which has no final-scan entry at all, is withheld;
    * otherwise the status is ``"pre-gate"`` and the notes say so.
    """
    raw = os.environ.get("FINAL_GATE_EXCLUSIONS", "").strip()
    if raw:
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, list):
            withheld = {
                (str(item.get("app_name") or ""), str(item.get("source") or ""))
                for item in parsed
                if isinstance(item, dict)
            }
            return withheld & set(pairs), {}, "reflected"
    if not _truthy(os.environ.get("FINAL_VT_SCAN")):
        return set(), {}, "pre-gate"
    if not _final_report_usable(final_payload, tag):
        return set(), {}, "pre-gate"
    verdicts = _vt_pair_verdicts(pairs, None, final_payload, tag)
    withheld = {
        pair
        for pair in pairs
        if not is_passing_verdict(verdicts.get(pair, "not scanned"))
    }
    return withheld, verdicts, "reflected"


def _normalize_selected(selected: list[dict]) -> list[dict]:
    """Collapse Gboard's sources to the single jason identity (HQ-M-47).

    The CI matrix is already collapsed by prepare_matrix, but a
    config-derived selection is not; either way the notes show one
    integrated Gboard entry.
    """
    gboard = [
        item
        for item in selected
        if str(item.get("app_name")) == "gboard"
        and (
            str(item.get("source")) in GBOARD_SOURCES
            or item.get("patch_sources")
        )
    ]
    if not gboard:
        return selected
    rest = [item for item in selected if item not in gboard]
    base = next(
        (item for item in gboard if str(item.get("source")) == "jason"),
        gboard[0],
    )
    integrated = dict(base)
    integrated["app_name"] = "gboard"
    integrated["source"] = "jason"
    integrated["patch_sources"] = list(GBOARD_SOURCES)
    integrated["source_label"] = GBOARD_SOURCE_LABEL
    return rest + [integrated]


def render(
    vt_results: Path = Path("virustotal_base_results.json"),
    vt_final: Path = Path("virustotal_final_results.json"),
    base_inputs: Path = Path("base-apk-inputs"),
    last_tags: Path = Path("last-tags.json"),
) -> str:
    # HQ-C-16: the successful CI matrix is authoritative; with no
    # EXPECTED_MATRIX it is empty (prepare_matrix parity), never a
    # fallback to every enabled config app.
    selected = _normalize_selected(_successful_release_matrix())

    tag = _release_tag_from_previous_step()
    base_payload = virustotal_gate.load_report(vt_results)
    final_payload = virustotal_gate.load_report(vt_final)

    records_list = _exclusion_records()
    excluded = {
        (str(item.get("app_name") or ""), str(item.get("source") or ""))
        for item in records_list
    }
    withheld = [
        item
        for item in selected
        if (str(item["app_name"]), str(item["source"])) in excluded
    ]
    if withheld:
        selected = [
            item
            for item in selected
            if (str(item["app_name"]), str(item["source"])) not in excluded
        ]

    # HQ-C-08 (notes side): reflect the final gate outcome where it
    # is knowable at render time; otherwise the coverage section
    # marks the notes as pre-gate.
    selected_pairs = sorted(
        {(str(item["app_name"]), str(item["source"])) for item in selected}
    )
    final_withheld, final_verdicts, gate_status = _final_gate_outcome(
        selected_pairs, final_payload, tag
    )
    if final_withheld:
        withheld = withheld + [
            item
            for item in selected
            if (str(item["app_name"]), str(item["source"])) in final_withheld
        ]
        selected = [
            item
            for item in selected
            if (str(item["app_name"]), str(item["source"]))
            not in final_withheld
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

    lines.extend(
        _coverage_lines(
            pairs,
            tag=tag,
            base_payload=base_payload,
            final_payload=final_payload,
            final_gate_status=gate_status,
        )
    )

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
            final_payload=final_payload,
        )
    )

    if withheld:
        lines.extend(
            [
                "",
                "## Excluded by VirusTotal scan",
                "",
                "The apps below were built successfully but withheld from "
                "this release because a VirusTotal scan — of the base APK "
                "or of the final patched APK — did not return a passing "
                "verdict (clean or clean-tolerated).",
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
        for item in withheld:
            withheld_grouped[str(item["source"])].append(str(item["app_name"]))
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
                            or final_verdicts.get((app, source))
                            or "unknown"
                        )
                        for app in apps
                    }
                )
            )
            lines.append(
                f"| {apps_text} | {_source_cell(source, url)} | {verdicts} |"
            )

    lines.extend(["", f"[Details / 詳細]({_readme_url()})"])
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
    subprocess.run(
        ["git", "pull", "--rebase", "--autostash", "origin", "main"],
        check=True,
    )
    subprocess.run(["git", "push", "origin", "HEAD:main"], check=True)


def _generate_and_publish_release_details(
    output: Path,
    vt_results: Path = Path("virustotal_base_results.json"),
    vt_final: Path = Path("virustotal_final_results.json"),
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
        virustotal_final=vt_final,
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
    if payload is None:
        exclusions = virustotal_gate.unknown_exclusions(pairs)
    else:
        # Same expected-file enumeration as the create-release gate
        # (C5-03): the notes must reflect the same decision.
        exclusions = virustotal_gate.compute_exclusions(
            payload,
            pairs,
            expected_files=virustotal_gate.expected_base_files(
                Path("base-apk-inputs")
            ),
            expected_hashes=virustotal_gate.expected_base_hashes(
                Path("base-apk-inputs")
            ),
        )
    virustotal_gate.apply_exclusions(
        exclusions,
        artifact_root=Path("all-apks"),
        release_dir=Path("release-apks"),
        exclusions_path=virustotal_gate.DEFAULT_EXCLUSIONS_PATH,
        release_tag=_release_tag_from_previous_step(),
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
    parser.add_argument(
        "--vt-final",
        type=Path,
        default=Path("virustotal_final_results.json"),
        help="final-APK VirusTotal report (default: %(default)s)",
    )
    # Programmatic callers (tests) pass nothing and get the defaults;
    # the CLI entry point below passes sys.argv[1:] explicitly, so
    # running under pytest never inherits pytest's own argv.
    args = parser.parse_args(argv if argv is not None else [])
    output = Path(os.environ.get("RELEASE_NOTES_PATH", "release_notes.md"))

    _apply_virustotal_gate()

    if _generate_and_publish_release_details(
        output, args.vt_results, args.vt_final
    ):
        print(f"Linked release notes generated: {output}")
        return

    # Local/tests/fallback behavior stays compatible with the previous notes
    # generator when release artifacts are not present.
    output.write_text(
        _fit_release_notes(render(args.vt_results, args.vt_final)),
        encoding="utf-8",
    )
    print(f"Release notes generated: {output}")


if __name__ == "__main__":
    main(sys.argv[1:])
