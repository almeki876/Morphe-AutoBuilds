"""Generate the Obtainium / ObtainX install-link catalog.

The catalog (``Morphe-AutoBuilds-Obtainium.md``) holds one registration
button per configured app/source target from ``my-patch-config.json``.
It used to be maintained by hand, which let it drift: buttons for new
targets were missing and some filters still pointed at renamed sources.

This generator reconciles the catalog with the configuration:

- Entries whose target still exists keep their section, position,
  display name and id, so the diff stays reviewable.
- Every entry's APK filter is regenerated from its target with the
  canonical rule in :func:`apk_filter`, which repairs stale filters.
- Every entry's required settings (``REQUIRED_SETTINGS``) are forced
  on every regeneration, not merely preserved from the template
  button: incremental releases, pseudo-version tracking and the
  client-side VirusTotal scan all break silently when one drifts
  (2026-12-29 ObtainX "Needs attention" on a real device).
- Source replacements are detected from the release history and
  persisted in ``obtainium-migrations.json`` with a generated
  migration table in the catalog.  Regenerating a button repairs
  the catalog, but a registration already on a device keeps its old
  APK filter forever, so the old -> new filter mapping must reach
  the user as data, not as a hand-written list.
- Targets without a button gain one (derived name, deterministic id);
  buttons whose target disappeared are removed.
- Only targets with a published APK get a button (2026-12-27): a
  button for a never-published leg registers an app Obtainium can
  never update and housekeeping flags forever.  Publication is read
  from the Direct-Download catalog (rewritten before this generator
  runs in save_successful_state), so the first published release
  adds the button on the next refresh.  A missing/unreadable/empty
  catalog fails generation instead of silently dropping every
  button.

A source ending in ``-clone`` shares the section of its base source
(same upstream repository) and its button name gains a ``(Clone)``
suffix.  Gboard is the one combined entry: the ``adobo`` and
``morning-entree`` targets are covered by the ``jason`` button, whose
APK assets carry the ``jason`` source name.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import re
import sys
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scripts.find_unpublished_targets import ASSET_RE as _ASSET_RE
from scripts.generate_direct_download_md import (
    SOURCE_LABELS,
    _flatten_releases,
    app_label,
    configured_target_order,
    source_metadata,
)

CATALOG_FILE = Path("Morphe-AutoBuilds-Obtainium.md")
REPOSITORY_URL = "https://github.com/almeki876/Morphe-AutoBuilds"
BADGE_URL = (
    "https://raw.githubusercontent.com/ImranR98/Obtainium/main/assets/"
    "graphics/badge_obtainium.png"
)

# Settings every registration must carry, forced on each render.
# Each one is load-bearing for this repository's release shape:
# - fallbackToOlderReleases: releases are incremental (only updated
#   apps), so the newest release usually does not contain a given
#   app; without fallback the client reports the filter as matching
#   no release ("Needs attention", 2026-12-29 real device).
# - includePrereleases: a release flagged prerelease must not hide
#   the only copy of an app from tracking.
# - versionDetection "pseudo": the tracked version is the release
#   tag, not the APK version name; comparing against the OS version
#   name would report every app as permanently out of date (or
#   newer than the source).
# - sortMethodChoice "date": incremental releases must be scanned
#   newest-first by publication date, not by tag/version ordering.
# - autoApkFilterByArch: several architectures can share one filter;
#   without arch filtering the client asks the user to pick and
#   background updates stall.
# - enableVirusTotalScan off: the pipeline VirusTotal-gates the
#   original APK server-side; a client-side rescan blocks patched
#   APKs carrying a generic PUP detection (failureInvalid).
REQUIRED_SETTINGS: dict[str, object] = {
    "includePrereleases": True,
    "fallbackToOlderReleases": True,
    "sortMethodChoice": "date",
    "versionDetection": "pseudo",
    "autoApkFilterByArch": True,
    "enableVirusTotalScan": False,
}

MIGRATIONS_FILE = Path("obtainium-migrations.json")
MIGRATIONS_BEGIN = "<!-- BEGIN GENERATED MIGRATIONS -->"
MIGRATIONS_END = "<!-- END GENERATED MIGRATIONS -->"

DEFAULT_HEADER = """# Obtainium / ObtainX Install Links

English | [日本語ガイド](Morphe-AutoBuilds-Obtainium.ja.md)

Open the button for the app and patch source you want on your Android device, then import it into Obtainium or ObtainX. Each button tracks only APKs for that app/source combination. Different patch sources for the same app are listed separately.

To register every combination at once, import [obtainium-apps.json](obtainium-apps.json) from this repository in Obtainium or ObtainX; per-source files are under [obtainium/](obtainium/).

## How to import

### Obtainium — one app at a time

1. Install Obtainium on your Android device.
2. Open this page on the device and tap the button for the app and patch source you want.
3. Obtainium opens with the app pre-filled. Tap **Add** to register it.
4. Open the registered app in Obtainium and tap **Get** to download and install the APK. Later updates for that app/source combination appear in Obtainium automatically.

### Obtainium — every combination at once

1. Download [obtainium-apps.json](obtainium-apps.json) to your device.
2. In Obtainium, open **Settings → Import/Export**.
3. Run the import action and select the downloaded `obtainium-apps.json`.
4. Every combination is registered at once. Delete the entries you do not need.

### ObtainX

ObtainX reads the same import format as Obtainium, so both methods above work the same way:

1. Install ObtainX on your Android device.
2. For one app, open this page on the device, tap its button, and confirm the registration in ObtainX.
3. For every combination at once, download [obtainium-apps.json](obtainium-apps.json) and import it from **Settings → Import/Export** in ObtainX. Per-source files are under [obtainium/](obtainium/).

Check the [latest release](https://github.com/almeki876/Morphe-AutoBuilds/releases/latest) for the APK source, version, SHA-256 hash, and scan results for the original, unpatched APK.
"""

# Section heading labels that differ from SOURCE_LABELS.
HEADING_LABELS = {
    "hoomans": "Hoomans",
    "lain": "Lain-Patches",
    "venus": "VenusIsJaded",
    "proteus": "ineednotitle (Proteus-Patches)",
    "slick": "slick-morphe",
    "rico": "Rico957",
    "mightymichs": "MightyMichs-Patches",
}

# Display names that cannot be derived from the app slug.
NAME_OVERRIDES = {
    ("yuucho-ninsho", "rushiranpise"): "ゆうちょ認証",
    ("yuucho-ninsho", "rushiranpise-universal"): "ゆうちょ認証",
    ("yuucho-tsucho", "rushiranpise"): "ゆうちょ通帳",
    ("yuucho-tsucho", "rushiranpise-universal"): "ゆうちょ通帳",
    ("prime-video-android-tv", "ajstrick81"): "Prime Video (Android TV)",
    ("netflix-ninja", "ajstrick81"): "Netflix (Android TV)",
    ("prime-video-android-tv", "ajstrick81-clone"): "Prime Video (Android TV) (Clone)",
    ("gboard", "jason"): "Gboard (Jason + Adobo + Morning-Entree)",
    ("gboard", "pixelboard"): "PixelBoard",
    ("gboard", "panta"): "Panta",
    ("gboard", "gboard-samsung"): "GboardSamsung",
    ("mi-fitness", "callmebeyonder"): "Mi Fitness (callMeBeyonder + d3vv3)",
    ("github", "amfakh"): "GitHub",
    ("soundcloud", "v4n1x"): "SoundCloud",
    ("wps-office", "gindoki19"): "WPS Office",
    ("xrecorder", "rimixyz"): "XRecorder",
    ("lightroom", "mightymichs"): "Lightroom Mobile",
    ("smart_launcher", "heval"): "Smart Launcher",
}

# Targets covered by another target's single combined button.
COMBINED_TARGETS = {
    ("gboard", "jason"): [
        ("gboard", "adobo"),
        ("gboard", "morning-entree"),
        ("gboard", "rambler-enhancements"),
        ("gboard", "gboard-tweaks"),
        ("gboard", "encarnian"),
    ],
    ("mi-fitness", "callmebeyonder"): [("mi-fitness", "d3vv3")],
}

_ENTRY_RE = re.compile(r"### (?P<name>.+)\n\n<a href=\"(?P<href>[^\"]+)\"")
_SECTION_RE = re.compile(r"## \[(?P<label>[^\]]+)\]\((?P<url>[^)]+)\)\n")


def _escape(segment: str) -> str:
    return segment.replace("-", r"\-")


def apk_filter(
    app: str,
    source: str,
    apps_for_source: list[str],
    sources_for_app: list[str] | None = None,
) -> str:
    """Return the canonical Obtainium APK filter for one target.

    When a longer app slug starts with ``app-`` (YouTube vs.
    YouTube Music, Brave vs. Brave Beta), the shorter app's filter
    excludes the longer ones with a negative lookahead so each button
    tracks only its own APKs.  The same guard applies on the source
    side: when the same app also has a longer source starting with
    ``source-`` (``ajstrick81`` vs. ``ajstrick81-clone``,
    ``rushiranpise`` vs. ``rushiranpise-universal``), the shorter
    source's filter must not swallow the longer source's assets —
    ``-ajstrick81-`` is a substring of ``-ajstrick81-clone-``.
    """
    longer = [other for other in apps_for_source if other.startswith(app + "-")]
    lookahead = ""
    if longer:
        segments = sorted({other[len(app) + 1 :].split("-")[0] for other in longer})
        lookahead = "(?!" + "|".join(segment + "-" for segment in segments) + ")"
    source_guard = ""
    if sources_for_app:
        longer_sources = [s for s in sources_for_app if s.startswith(source + "-")]
        if longer_sources:
            segments = sorted(
                {s[len(source) + 1 :].split("-")[0] for s in longer_sources}
            )
            source_guard = "(?!" + "|".join(segment + "-" for segment in segments) + ")"
    return f"^{_escape(app)}-{lookahead}.*-{_escape(source)}-{source_guard}.*\\.apk$"


def _decode_href(href: str) -> dict:
    query = urllib.parse.parse_qs(urllib.parse.urlparse(href).query)
    raw = query["r"][0]
    prefix = "obtainium://app/"
    if not raw.startswith(prefix):
        raise ValueError("unexpected Obtainium redirect payload")
    return json.loads(raw[len(prefix) :])


def _encode_href(payload: dict) -> str:
    inner = json.dumps(payload, separators=(",", ":"))
    return (
        "https://apps.obtainium.imranr.dev/redirect?r=obtainium://app/"
        + urllib.parse.quote(inner, safe="")
    )


def _entry_filter(payload: dict) -> str:
    settings = json.loads(payload.get("additionalSettings") or "{}")
    return str(settings.get("apkFilterRegEx") or "")


def _with_setting(payload: dict, key: str, value: object) -> dict:
    """Replace only one setting's value inside the settings string.

    The rest of the nested JSON string keeps its original formatting, so
    regenerating a button does not reformat unrelated settings.
    """
    updated = copy.deepcopy(payload)
    settings_text = updated.get("additionalSettings") or "{}"
    match = re.search(rf'"{re.escape(key)}"\s*:\s*', settings_text)
    if match is None:
        # Missing key: append it, like _force_setting, instead of
        # crashing the whole render on one malformed button.
        closing = settings_text.rfind("}")
        if closing == -1:
            raise ValueError("additionalSettings is not a JSON object")
        prefix = settings_text[:closing].rstrip()
        separator = "" if prefix.endswith("{") else ","
        updated["additionalSettings"] = (
            prefix + separator + json.dumps(key) + ":" + json.dumps(value)
            + settings_text[closing:]
        )
        return updated
    _old, consumed = json.JSONDecoder().raw_decode(settings_text[match.end() :])
    updated["additionalSettings"] = (
        settings_text[: match.end()]
        + json.dumps(value)
        + settings_text[match.end() + consumed :]
    )
    return updated


def _with_filter(payload: dict, apk_filter_value: str) -> dict:
    return _with_setting(payload, "apkFilterRegEx", apk_filter_value)


def _force_setting(payload: dict, key: str, value: object) -> dict:
    """Force one setting, preserving the rest byte-for-byte.

    Returns the payload unchanged when the setting already holds
    ``value`` so regeneration stays byte-stable.  A payload that
    lacks the setting gains it (appended before the closing brace)
    rather than inheriting the client's default.
    """
    settings = json.loads(payload.get("additionalSettings") or "{}")
    if key in settings and settings[key] == value and (
        not isinstance(value, bool) or isinstance(settings[key], bool)
    ):
        return payload
    if key in settings:
        return _with_setting(payload, key, value)
    updated = copy.deepcopy(payload)
    settings_text = updated.get("additionalSettings") or "{}"
    closing = settings_text.rfind("}")
    if closing == -1:
        raise ValueError("additionalSettings is not a JSON object")
    prefix = settings_text[:closing].rstrip()
    separator = "" if prefix.endswith("{") else ","
    updated["additionalSettings"] = (
        prefix
        + separator
        + json.dumps(key)
        + ":"
        + json.dumps(value)
        + settings_text[closing:]
    )
    return updated


def _without_virustotal_scan(payload: dict) -> dict:
    """Force ``enableVirusTotalScan`` off (see REQUIRED_SETTINGS)."""
    return _force_setting(payload, "enableVirusTotalScan", False)


def _with_required_settings(payload: dict) -> dict:
    """Force every REQUIRED_SETTINGS entry on one button payload."""
    for key, value in REQUIRED_SETTINGS.items():
        payload = _force_setting(payload, key, value)
    return payload


def _normalized_filter(value: str) -> str:
    return value.replace("\\", "")


def _semantic_filter(value: str) -> str:
    """Collapse regex escapes that do not change what a filter matches.

    ``\\-`` and ``-`` (likewise ``\\.`` and ``.`` outside a character
    class) match the same filenames, so a button whose filter differs
    only by those escapes is kept byte-for-byte.  A doubled backslash
    (``\\\\.``) is a different, broken pattern and is not collapsed.
    """
    placeholder = "\x00"
    return (
        value.replace("\\\\", placeholder)
        .replace("\\-", "-")
        .replace("\\.", ".")
        .replace(placeholder, "\\\\")
    )


def _filter_target(filt: str, targets: list[tuple[str, str]]) -> tuple[str, str] | None:
    """Identify which configured target an existing filter belongs to.

    HQ-M-65: attribution must survive non-standard regex shapes, not
    only ``^<app>-...-<source>-...``.  Three routes are tried, in
    order: (1) the historical prefix/substring shape, (2) a synthetic
    asset probe -- the filter is compiled and applied to a canonical
    asset name per target, the way the client would match it, and
    (3) a loose token scan with lookaheads stripped.  A filter that
    genuinely matches no target still returns ``None``.
    """
    normalized = _normalized_filter(filt)
    candidates = sorted(targets, key=lambda t: len(t[0]) + len(t[1]), reverse=True)
    for app, source in candidates:
        if not normalized.startswith("^" + app + "-"):
            continue
        source_forms = [source]
        if source.endswith("-universal"):
            source_forms.append(source[: -len("-universal")])
        if any(f"-{form}-" in normalized for form in source_forms):
            return (app, source)
    # Route 2: synthetic probe (robust to anchors, classes, alternation).
    try:
        pattern = re.compile(filt)
    except re.error:
        pattern = None
    if pattern is not None:
        hits = [
            (app, source)
            for app, source in candidates
            if pattern.search(f"{app}-arm64-v8a-{source}-v1.0.0.apk")
        ]
        if len(hits) == 1:
            return hits[0]
        if hits:
            return hits[0]
    # Route 3: strip lookahead groups, then token-scan.
    loose = re.sub(r"\(\?[!=][^)]*\)", "", normalized).lstrip("^")
    for app, source in candidates:
        if app in loose and source in loose:
            return (app, source)
    return None


def parse_catalog(text: str) -> tuple[str, list[dict]]:
    """Split catalog text into its header and ordered sections/entries."""
    first_section = _SECTION_RE.search(text)
    if first_section is None:
        return text, []
    header = text[: first_section.start()]
    sections: list[dict] = []
    matches = list(_SECTION_RE.finditer(text))
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(text)
        body = text[match.end() : end]
        entries = []
        for entry_match in _ENTRY_RE.finditer(body):
            href = entry_match.group("href")
            entries.append(
                {
                    "name": entry_match.group("name"),
                    "href": href,
                    "payload": _decode_href(href),
                }
            )
        sections.append(
            {"label": match.group("label"), "url": match.group("url"), "entries": entries}
        )
    return header, sections


def derive_name(
    app: str, source: str, targets: list[tuple[str, str]]
) -> str:
    if (app, source) in NAME_OVERRIDES:
        return NAME_OVERRIDES[(app, source)]
    name = app_label(app)
    sources_for_app = {src for name_app, src in targets if name_app == app}
    if source.endswith("-clone"):
        name += " (Clone)"
    elif len(sources_for_app) > 1:
        name += f" ({SOURCE_LABELS.get(source, source)})"
    return name


def _new_payload(template: dict, app: str, source: str, name: str, filt: str) -> dict:
    payload = _with_required_settings(_with_filter(template, filt))
    payload["id"] = "temp." + hashlib.sha256(f"{app}/{source}".encode()).hexdigest()[:24]
    payload["name"] = name
    # The template is an existing button, which may predate a
    # repository move; new buttons always point at the canonical
    # repository (REPOSITORY_URL was previously a dead constant).
    payload["url"] = REPOSITORY_URL
    payload["author"] = REPOSITORY_URL.rstrip("/").split("/")[-2]
    return payload


INDEX_BEGIN = "<!-- BEGIN GENERATED INDEX -->"
INDEX_END = "<!-- END GENERATED INDEX -->"


def _anchor(heading: str) -> str:
    """GitHub's heading-anchor slug (W3-05)."""
    slug = heading.strip().lower()
    slug = re.sub(r"[^\w\- ]", "", slug, flags=re.UNICODE)
    return slug.replace(" ", "-")


def _strip_generated_block(header: str, begin_marker: str, end_marker: str) -> str:
    """Remove a previously generated block from the header.

    Generated blocks are regenerated on every render; without
    stripping, re-rendering the committed catalog would stack copies
    (the render must stay idempotent -- tests/test_generate_obtainium_md
    enforces it).
    """
    begin = header.find(begin_marker)
    end = header.find(end_marker)
    if begin == -1 or end == -1 or end < begin:
        return header
    return (
        header[:begin].rstrip("\n")
        + "\n"
        + header[end + len(end_marker):].lstrip("\n")
    )


def _strip_generated_index(header: str) -> str:
    return _strip_generated_block(header, INDEX_BEGIN, INDEX_END)


def detect_migrations(
    releases: object, targets: list[tuple[str, str]]
) -> list[dict]:
    """Find published app/source identities that no longer exist.

    A registration made while ``app`` shipped from ``oldSource``
    carries an APK filter naming that source; once the leg moves to
    another source the filter matches no current release and the
    client reports "Needs attention" forever.  Detection is purely
    data-driven: every non-draft release asset is parsed, and any
    (app, source) pair absent from the current configuration is a
    migration record carrying the newest release that still shipped
    it.  Nothing is hand-listed.
    """
    current = {(app.casefold(), source.casefold()) for app, source in targets}
    found: dict[tuple[str, str], dict] = {}
    for release in _flatten_releases(releases):
        if release.get("draft"):
            continue
        tag = str(release.get("tag_name") or "")
        when = str(release.get("published_at") or release.get("created_at") or "")
        for asset in release.get("assets") or []:
            if not isinstance(asset, dict):
                continue
            match = _ASSET_RE.match(str(asset.get("name") or ""))
            if match is None:
                continue
            app, source = match.group("app"), match.group("source")
            key = (app.casefold(), source.casefold())
            if key in current:
                continue
            record = found.get(key)
            if record is None or when > record["lastSeenAt"]:
                found[key] = {
                    "app": app,
                    "oldSource": source,
                    "lastSeenReleaseTag": tag,
                    "lastSeenAt": when,
                }
    return [found[key] for key in sorted(found)]


def _load_migrations(path: Path) -> list[dict]:
    """Read the persisted migration records (fail closed if corrupt).

    The file is the memory that keeps a migration visible after the
    old releases age out of any single history fetch; silently
    treating a corrupt file as empty would drop that guidance.
    """
    if not path.is_file():
        return []
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
        records = document["migrations"]
        if not isinstance(records, list):
            raise TypeError("migrations is not a list")
        for record in records:
            if not isinstance(record, dict) or not record.get("app") or not record.get("oldSource"):
                raise TypeError(f"malformed migration record: {record!r}")
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise ValueError(f"cannot read migration records {path}: {error}") from error
    return records


def _merge_migrations(stored: list[dict], detected: list[dict]) -> list[dict]:
    """Union of persisted and freshly detected records, newest wins."""
    merged: dict[tuple[str, str], dict] = {}
    for record in [*stored, *detected]:
        key = (str(record["app"]).casefold(), str(record["oldSource"]).casefold())
        current = merged.get(key)
        if current is None or str(record.get("lastSeenAt") or "") >= str(
            current.get("lastSeenAt") or ""
        ):
            merged[key] = {
                "app": str(record["app"]),
                "oldSource": str(record["oldSource"]),
                "lastSeenReleaseTag": str(record.get("lastSeenReleaseTag") or ""),
                "lastSeenAt": str(record.get("lastSeenAt") or ""),
            }
    return [merged[key] for key in sorted(merged)]


def _enrich_migrations(
    records: list[dict],
    targets: list[tuple[str, str]],
    published: set[tuple[str, str]],
) -> list[dict]:
    """Attach the old filter and the current replacement filters."""
    apps_for_source: dict[str, list[str]] = {}
    sources_for_app: dict[str, list[str]] = {}
    for app, source in targets:
        apps_for_source.setdefault(source, []).append(app)
        sources_for_app.setdefault(app, []).append(source)
    enriched = []
    for record in records:
        app, old_source = record["app"], record["oldSource"]
        replacements = []
        for target_app, target_source in targets:
            if target_app.casefold() != app.casefold():
                continue
            if (target_app.casefold(), target_source.casefold()) not in published:
                continue
            replacements.append(
                {
                    "source": target_source,
                    "name": derive_name(target_app, target_source, targets),
                    "filter": apk_filter(
                        target_app,
                        target_source,
                        apps_for_source[target_source],
                        sources_for_app[target_app],
                    ),
                }
            )
        enriched.append(
            {
                **record,
                "oldFilter": apk_filter(
                    app,
                    old_source,
                    [a for a, _s in targets if a == app or a.startswith(app + "-")],
                ),
                "replacements": replacements,
            }
        )
    return enriched


def _migration_lines(records: list[dict]) -> list[str]:
    """Generated "Needs attention" guidance for the catalog header."""
    visible = [record for record in records if record["replacements"]]
    if not visible:
        return []
    lines = [
        MIGRATIONS_BEGIN,
        "",
        "## Needs attention: a version or file filter no longer matches a release",
        "",
        "If Obtainium / ObtainX shows this for an app below, the patch source",
        "changed after you registered it, so the APK filter stored on your",
        "device still names the old source and matches no current release.",
        "Fix it either way:",
        "",
        "1. Edit the existing registration and replace its APK filter",
        "   (regular expression) with the current filter from the table.",
        "   Keep **fallback to older releases** and **include prereleases**",
        "   on: releases here are incremental, so the newest release usually",
        "   does not contain every app.",
        "2. Or register again from the app's current button below, update,",
        "   and then delete the old registration that shows the warning.",
        "",
        "The same mapping is persisted as data in",
        "[obtainium-migrations.json](obtainium-migrations.json) and is",
        "regenerated from the release history, never hand-edited.  Its",
        "`oldFilter` is the canonical reconstruction of the old filter and",
        "may differ from the exact string on a device in escapes or",
        "lookaheads; match on the app and old source, not byte equality.",
        "",
        "When an app lists several current sources, pick any one of them:",
        "each row is a complete replacement, not a set to combine.  An app",
        "that no longer appears in the table or the buttons below is no",
        "longer published; delete its registration.",
        "",
        "| App | Old source (last shipped) | Current source | Current APK filter |",
        "| --- | --- | --- | --- |",
    ]
    for record in visible:
        for replacement in record["replacements"]:
            filt = replacement["filter"].replace("|", r"\|")
            lines.append(
                f"| {record['app']} | {record['oldSource']} "
                f"({record['lastSeenReleaseTag']}) | {replacement['source']} "
                f"| `{filt}` |"
            )
    lines += ["", MIGRATIONS_END]
    return lines


def _dump_migrations(records: list[dict]) -> str:
    document = {"schemaVersion": 1, "migrations": records}
    return json.dumps(document, ensure_ascii=False, indent=2) + "\n"


def _published_pairs(
    config_path: Path,
    published_targets: set[tuple[str, str]] | None,
) -> set[tuple[str, str]]:
    if published_targets is not None:
        return {(a.casefold(), s.casefold()) for a, s in published_targets}
    catalog = config_path.parent / "Morphe-AutoBuilds-Direct-Download.md"
    try:
        text = catalog.read_text(encoding="utf-8")
        pairs = set()
        for name in re.findall(r"\(([^)\s]+\.apk)\)", text):
            parsed = _ASSET_RE.match(name.rsplit("/", 1)[-1])
            if parsed:
                pairs.add(
                    (parsed.group("app").casefold(), parsed.group("source").casefold())
                )
    except OSError as error:
        raise ValueError(
            f"cannot read published catalog {catalog}: {error}; "
            "refusing to guess which targets are published"
        ) from error
    if not pairs:
        raise ValueError(
            f"published catalog {catalog} lists no APKs; "
            "refusing to drop every Obtainium button"
        )
    return pairs


def render(
    existing_text: str | None,
    *,
    config_path: Path = Path("my-patch-config.json"),
    source_root: Path = Path("sources"),
    published_targets: set[tuple[str, str]] | None = None,
    releases: object = None,
    migrations: list[dict] | None = None,
) -> str:
    text, _records = _render(
        existing_text,
        config_path=config_path,
        source_root=source_root,
        published_targets=published_targets,
        releases=releases,
        migrations=migrations,
    )
    return text


def _render(
    existing_text: str | None,
    *,
    config_path: Path = Path("my-patch-config.json"),
    source_root: Path = Path("sources"),
    published_targets: set[tuple[str, str]] | None = None,
    releases: object = None,
    migrations: list[dict] | None = None,
) -> tuple[str, list[dict]]:
    published = _published_pairs(config_path, published_targets)
    targets = configured_target_order(config_path)
    stored = (
        migrations
        if migrations is not None
        else _load_migrations(config_path.parent / MIGRATIONS_FILE)
    )
    detected = detect_migrations(releases, targets) if releases else []
    current = {(app.casefold(), source.casefold()) for app, source in targets}
    merged = [
        record
        for record in _merge_migrations(stored, detected)
        # A source that came back is not a migration any more; keeping
        # the record would tell users to replace a filter with itself.
        if (record["app"].casefold(), record["oldSource"].casefold()) not in current
    ]
    records = _enrich_migrations(merged, targets, published)
    target_set = set(targets)
    covered_by: dict[tuple[str, str], tuple[str, str]] = {}
    for main_target, extras in COMBINED_TARGETS.items():
        for extra in extras:
            covered_by[extra] = main_target

    apps_for_source: dict[str, list[str]] = {}
    sources_for_app: dict[str, list[str]] = {}
    for app, source in targets:
        apps_for_source.setdefault(source, []).append(app)
        sources_for_app.setdefault(app, []).append(source)

    metadata = source_metadata(source_root)

    if existing_text:
        header, sections = parse_catalog(existing_text)
    else:
        header, sections = DEFAULT_HEADER, []
    if not header.endswith("\n"):
        header += "\n"
    header = _strip_generated_index(header)
    header = _strip_generated_block(header, MIGRATIONS_BEGIN, MIGRATIONS_END)

    template_payload: dict | None = None
    for section in sections:
        for entry in section["entries"]:
            template_payload = entry["payload"]
            break
        if template_payload is not None:
            break

    # Reconcile existing entries with the configuration.
    present: set[tuple[str, str]] = set()
    for section in sections:
        kept = []
        for entry in section["entries"]:
            target = _filter_target(_entry_filter(entry["payload"]), targets)
            if target is None or target in present:
                continue
            if (target[0].casefold(), target[1].casefold()) not in published:
                # Never published: no button (see module docstring).
                continue
            present.add(target)
            for extra, main_target in covered_by.items():
                if main_target == target:
                    present.add(extra)
            canonical = apk_filter(
                target[0], target[1], apps_for_source[target[1]], sources_for_app[target[0]]
            )
            if target in NAME_OVERRIDES:
                entry["name"] = NAME_OVERRIDES[target]
                entry["payload"]["name"] = NAME_OVERRIDES[target]
            normalized = _with_required_settings(entry["payload"])
            if _semantic_filter(_entry_filter(entry["payload"])) != _semantic_filter(
                canonical
            ):
                normalized = _with_filter(normalized, canonical)
            if normalized != entry["payload"] or target in NAME_OVERRIDES:
                entry["payload"] = normalized
                entry["href"] = _encode_href(entry["payload"])
            entry["target"] = target
            kept.append(entry)
        section["entries"] = kept
    sections = [section for section in sections if section["entries"] or True]

    # Move kept entries that sit in another source's section (an
    # Amazon Shopping button with a rushiranpise filter lived in the
    # RookieEnough section).  An entry moves only when a section for
    # its own source — or, for clones, its base source — already
    # exists; sources without their own section keep their current
    # home (the rushiranpise-universal buttons stay under
    # rushiranpise, which is a deliberate grouping).
    section_by_url = {s["url"]: s for s in sections if s["url"]}
    for section in sections:
        kept = []
        for entry in section["entries"]:
            target = entry.get("target")
            destination = None
            if target is not None:
                entry_source = target[1]
                base_source = (
                    entry_source[: -len("-clone")]
                    if entry_source.endswith("-clone")
                    else entry_source
                )
                for candidate in (entry_source, base_source):
                    _label, candidate_url = metadata.get(candidate, (None, None))
                    if (
                        candidate_url
                        and candidate_url != section["url"]
                        and candidate_url in section_by_url
                    ):
                        destination = section_by_url[candidate_url]
                        break
            if destination is None:
                kept.append(entry)
            else:
                destination["entries"].append(entry)
        section["entries"] = kept

    # Add buttons for targets that do not have one yet.
    for app, source in targets:
        if (app, source) in present:
            continue
        if (app.casefold(), source.casefold()) not in published:
            continue
        if (app, source) in covered_by:
            # Covered by the main target's combined button, even when
            # that button is itself newly added in this render (Mi
            # Fitness callMeBeyonder + d3vv3, 2026-12-26).
            continue
        if template_payload is None:
            raise ValueError("cannot derive a button without an existing template entry")
        filt = apk_filter(app, source, apps_for_source[source], sources_for_app[app])
        name = derive_name(app, source, targets)
        entry = {
            "name": name,
            "href": "",
            "payload": _new_payload(template_payload, app, source, name, filt),
            "target": (app, source),
        }
        entry["href"] = _encode_href(entry["payload"])

        _label, source_url = metadata.get(source, (SOURCE_LABELS.get(source, source), None))
        base_source = source[: -len("-clone")] if source.endswith("-clone") else source
        _base_label, base_url = metadata.get(
            base_source, (SOURCE_LABELS.get(base_source, base_source), None)
        )
        section = next(
            (s for s in sections if source_url and s["url"] == source_url),
            None,
        )
        if section is None and base_url:
            section = next((s for s in sections if s["url"] == base_url), None)
        if section is None:
            section = {
                "label": HEADING_LABELS.get(source, SOURCE_LABELS.get(source, source)),
                "url": source_url or base_url or "",
                "entries": [],
            }
            sections.append(section)
        # A clone button goes right after the base source's button for the app.
        insert_at = len(section["entries"])
        if source.endswith("-clone"):
            for index, existing in enumerate(section["entries"]):
                if existing.get("target") == (app, base_source):
                    insert_at = index + 1
                    break
        section["entries"].insert(insert_at, entry)
        present.add((app, source))

    index_lines = ["## Index", ""]
    for section in sections:
        if not section["entries"]:
            continue
        entries = ", ".join(
            f"[{entry['name']}](#{_anchor(entry['name'])})"
            for entry in section["entries"]
        )
        index_lines.append(f"- {entries}")
    migration_lines = _migration_lines(records)
    lines = [
        header.rstrip("\n"),
        "",
        *(migration_lines + [""] if migration_lines else []),
        INDEX_BEGIN,
        "",
        *index_lines,
        "",
        INDEX_END,
    ]
    for section in sections:
        if not section["entries"]:
            continue
        heading = (
            f"## [{section['label'] }]({section['url']})"
            if section["url"]
            else f"## {section['label']}"
        )
        lines.append(heading)
        lines.append("")
        for entry in section["entries"]:
            lines.append(f"### {entry['name']}")
            lines.append("")
            lines.append(
                f'<a href="{entry["href"]}"><img src="{BADGE_URL}" '
                f'alt="Get {entry["name"]} on Obtainium" width="180"></a>'
            )
            lines.append("")
    return "\n".join(lines).rstrip() + "\n", records


IMPORT_FILE = Path("obtainium-apps.json")
IMPORT_DIR = Path("obtainium")


def import_document(payloads: list[dict]) -> dict:
    """Return an Obtainium/ObtainX bulk-import document.

    The document is the standard export shape (``{"apps": [...]}``)
    and every app object is the exact payload the corresponding
    button carries, so importing the file registers the same apps —
    same ids, same filters — as tapping each button.
    """
    return {"apps": payloads}


def _dump_import(payloads: list[dict]) -> str:
    return json.dumps(import_document(payloads), ensure_ascii=False, indent=2) + "\n"


def render_import_files(
    existing_text: str | None,
    *,
    output_name: str = str(CATALOG_FILE),
    config_path: Path = Path("my-patch-config.json"),
    source_root: Path = Path("sources"),
    published_targets: set[tuple[str, str]] | None = None,
    releases: object = None,
    migrations: list[dict] | None = None,
) -> dict[str, str]:
    """Render the catalog plus the bulk-import JSON files.

    Returns a mapping of repository-relative paths to file contents:
    the Markdown catalog, ``obtainium-apps.json`` with every button's
    payload, one subset per base source under ``obtainium/``, and
    ``obtainium-migrations.json`` with the persisted source-change
    records the catalog's migration table is rendered from.
    """
    text, records = _render(
        existing_text,
        config_path=config_path,
        source_root=source_root,
        published_targets=published_targets,
        releases=releases,
        migrations=migrations,
    )
    targets = configured_target_order(config_path)
    _header, sections = parse_catalog(text)
    all_payloads: list[dict] = []
    subsets: dict[str, list[dict]] = {}
    for section in sections:
        for entry in section["entries"]:
            payload = entry["payload"]
            all_payloads.append(payload)
            target = _filter_target(_entry_filter(payload), targets)
            slug = "misc"
            if target is not None:
                target_source = target[1]
                slug = (
                    target_source[: -len("-clone")]
                    if target_source.endswith("-clone")
                    else target_source
                )
            subsets.setdefault(slug, []).append(payload)
    files = {
        output_name: text,
        str(IMPORT_FILE): _dump_import(all_payloads),
        str(MIGRATIONS_FILE): _dump_migrations(records),
    }
    for slug in sorted(subsets):
        files[str(IMPORT_DIR / f"obtainium-apps-{slug}.json")] = _dump_import(
            subsets[slug]
        )
    return files


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default=str(CATALOG_FILE))
    parser.add_argument("--config", default="my-patch-config.json")
    parser.add_argument("--sources", default="sources")
    parser.add_argument(
        "--json",
        action="store_true",
        help="also write obtainium-apps.json and the per-source subsets",
    )
    parser.add_argument(
        "--history",
        default=None,
        help="release-history JSON used to detect source migrations",
    )
    args = parser.parse_args()
    try:
        output = Path(args.output)
        existing = output.read_text(encoding="utf-8") if output.is_file() else None
        releases = (
            json.loads(Path(args.history).read_text(encoding="utf-8"))
            if args.history
            else None
        )
        if args.json:
            files = render_import_files(
                existing,
                output_name=str(output),
                config_path=Path(args.config),
                source_root=Path(args.sources),
                releases=releases,
            )
            for relative, content in files.items():
                path = Path(relative)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
            return 0
        text, records = _render(
            existing,
            config_path=Path(args.config),
            source_root=Path(args.sources),
            releases=releases,
        )
        output.write_text(text, encoding="utf-8")
        # Persist detected migrations even without --json, or the
        # table rendered from --history would vanish next render.
        (Path(args.config).parent / MIGRATIONS_FILE).write_text(
            _dump_migrations(records), encoding="utf-8"
        )
        return 0
    except Exception as error:  # HQ-H-39: surface as problem code 2, not exit-1 silence
        message = f"{type(error).__name__}: {error}"
        try:
            from src.redaction import redact_secrets

            message = redact_secrets(message)
        except Exception:
            pass
        print(f"Obtainium catalog generation problem: {message}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
