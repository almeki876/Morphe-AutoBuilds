#!/usr/bin/env python3
"""Generate the Morphe-AutoBuilds search site (docs/index.html + docs/catalog.json).

Data sources, in order of authority:
  1. Repository structured data: my-patch-config.json (legs), sources/*.json
     (bundle repositories/hosts), release-details/*/apps/*/variants/*/
     (applied/excluded patches, output package, bundle version),
     obtainium-apps.json (Obtainium registration payloads).
  2. Host APIs (GitHub/GitLab/Codeberg) for star counts, and the GitHub
     releases API for current APK download URLs.
  3. scripts/search_site_seed.json for app/bundle display attributes
     (names, icons, categories) that have no structured source yet.

Markdown catalogs are never parsed. Validation runs before anything is
written; on failure the previous docs/ output is left untouched.
"""
from __future__ import annotations

import argparse
import collections
import copy
import datetime
import io
import json
import os
import re
import sys
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SEED = ROOT / "scripts" / "search_site_seed.json"
TEMPLATE = ROOT / "scripts" / "search_site_template.html"
DOCS = ROOT / "docs"
REPO = "almeki876/Morphe-AutoBuilds"
JST = datetime.timezone(datetime.timedelta(hours=9))

# Warnings that are known and accepted. Anything else fails generation.
WARN_ALLOW = {
    # Only legs that are still unreleased may warn.  Published legs
    # are NOT allow-listed: if their downloads/patch records vanish
    # from a regeneration, generation fails instead of silently
    # republishing them as "Not yet built" (published-leg guard;
    # telegram/samsung-keyboard/gmail/google-maps/google-docs/
    # gemini/meta-ai/discord entries removed 2026-12-27 after
    # catalog showed them OK; kazexor 10 new legs removed
    # 2027-01-01 after catalog showed all 12 kazexor legs OK,
    # zalo last in release 2027.01.01.1237).
    # google-camera: compatible APK unobtainable (skip);
    # gta-san-andreas/minecraft: paid, no lawful free route (skip);
    # swift-backup pair removed 2027-01-01: published in
    # 2026.12.30.2319 and catalog OK, so the temporary warnings
    # were stale (caught by test_warn_allow_has_no_published_leg).
    "未リリース?: google-camera×euthopiar",
    "パッチ記録なし: google-camera×euthopiar",
    "未リリース?: gta-san-andreas×gtasa-de",
    "パッチ記録なし: gta-san-andreas×gtasa-de",
    "未リリース?: minecraft×hajs110208",
    "パッチ記録なし: minecraft×hajs110208",
    # Samsung Keyboard is not listed on Google Play (Galaxy Store
    # only), so no Play icon can be fetched.
    "アイコンなし: Samsung Keyboard",
}


def http_json(url: str, token: str | None = None):
    import time
    import urllib.error

    for attempt in range(3):
        req = urllib.request.Request(url, headers={"User-Agent": "morphe-autobuilds-search-site"})
        if token:
            req.add_header("Authorization", f"Bearer {token}")
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            if e.code not in (403, 429, 500, 502, 503) or attempt == 2:
                raise
            time.sleep(5 * (attempt + 1))


def host_of(url: str | None) -> str:
    if not url:
        return "github"
    if "gitlab.com" in url:
        return "gitlab"
    if "codeberg.org" in url:
        return "codeberg"
    return "github"


def tag_url(repo_url: str, host: str, tag: str) -> str:
    tag = urllib.parse.quote(tag, safe="")
    if host == "gitlab":
        return f"{repo_url}/-/releases/{tag}"
    return f"{repo_url}/releases/tag/{tag}"


def fetch_stars(bundle: dict, token: str | None) -> int | None:
    repo, host = bundle.get("repo"), bundle.get("host")
    if not repo:
        return None
    try:
        if host == "gitlab":
            data = http_json(
                "https://gitlab.com/api/v4/projects/" + urllib.parse.quote(repo, safe="")
            )
            return data.get("star_count")
        if host == "codeberg":
            data = http_json(f"https://codeberg.org/api/v1/repos/{repo}")
            return data.get("stars_count")
        data = http_json(f"https://api.github.com/repos/{repo}", token)
        return data.get("stargazers_count")
    except Exception as e:  # keep previous value, record the failure
        print(f"stars fetch failed {repo}: {e}", file=sys.stderr)
        return None


# Build-report reasons are copied from patch CLI log lines, which
# carry ANSI styling escapes (e.g. "\x1b[3mpatch\x1b[0m\x1b[2m=
# \x1b[0m...").  They reached the published catalog verbatim in
# excludedPatches reasons (2026-12-28, youtube/anddea x4 and
# youtube-music/anddea x5).  Strip them when patch records are
# ingested, and let validate() reject any escape that arrives by
# another route instead of publishing it.
ANSI_RE = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])"
)


def strip_ansi(value: object) -> str:
    # Only strings carry escapes.  Stringifying a non-string (the
    # dict form of an excluded_patches entry) would publish its
    # repr as display text, so non-strings become empty here and
    # callers unpack structured entries explicitly.
    if not isinstance(value, str):
        return ""
    return ANSI_RE.sub("", value)


def _patch_entry(entry: object) -> tuple[str, str]:
    """(name, reason) from a build-report patch entry.

    applied_patches entries are plain names, but excluded_patches
    entries are dicts carrying name/reason (2026-12-28:
    youtube-music/anddea x5, "explicitly disabled in
    my-patch-config.json or patches allowlist").  Treating a dict
    entry as a name published the dict itself (later its repr)
    as the patch name and dropped the reason.
    """
    if isinstance(entry, dict):
        return strip_ansi(entry.get("name")), strip_ansi(entry.get("reason"))
    return strip_ansi(entry), ""


def _ansi_paths(obj: object, path: str = "") -> list[str]:
    """Paths of every string in the catalog still carrying ANSI."""
    found: list[str] = []
    if isinstance(obj, str):
        if ANSI_RE.search(obj):
            found.append(path or "(root)")
    elif isinstance(obj, dict):
        for key, value in obj.items():
            if isinstance(key, str) and ANSI_RE.search(key):
                found.append(f"{path}/{key!r} (key)")
            found += _ansi_paths(value, f"{path}/{key}")
    elif isinstance(obj, list):
        for index, value in enumerate(obj):
            found += _ansi_paths(value, f"{path}[{index}]")
    return found


def _variant_key(value: object) -> str:
    """Alphanumeric-lowercase key for variant/source matching.

    Release-details variant directories carry config source ids
    ("gboard-samsung") while seed legs carry display variants
    ("GboardSamsung"); exact/lowercase comparison never matched,
    so that leg kept version=null while downloads rendered it OK
    (2026-12-27 catalog).  Separators/case are not identity.
    """
    return re.sub(r"[^a-z0-9]", "", str(value or "").lower())


_SLUG_ALIAS = {"photoshop-mix": "adobe-photoshop-mix",
               "lightroom": "lightroom-mobile", "nova": "nova-launcher",
               "disney-plus": "disney-android-tv",
               "netflix-ninja": "netflix-android-tv",
               "castplugin-musicolet": "cast-plug-in-for-musicolet"}


def _app_slug(value: object) -> str:
    """Catalog app slug for a release-details/exclusion app name.

    Release-details directories use underscores where catalog app
    ids use hyphens (smart_launcher vs smart-launcher, 2026-12-28
    Search Site failure); separators are not identity.
    """
    slug = str(value or "").strip().lower().replace("_", "-")
    return _SLUG_ALIAS.get(slug, slug)


def refresh_patch_records(cat: dict, root: Path | None = None) -> None:
    """Overlay newest release-details build-report.json onto each leg.

    Structured source only: applied_patches / excluded_patches /
    feature_failures / output_package / version from build-report.json,
    bundle tag from last-tags.json. No Markdown parsing.
    """
    base = root or ROOT
    details = base / "release-details"
    if not details.exists():
        raise SystemExit("release-details missing; refusing to publish stale site")
    last_tags = {}
    lt = base / "last-tags.json"
    if lt.exists():
        last_tags = json.loads(lt.read_text(encoding="utf-8"))
    records = []
    for br in details.glob("*/apps/*/variants/*/developer/build-report.json"):
        tag, slug, variant = br.parts[-7], br.parts[-5], br.parts[-3]
        try:
            report = json.loads(br.read_text(encoding="utf-8"))
        except Exception:
            continue
        if report.get("status") != "success" or not report.get("applied_patches"):
            continue
        records.append({"tag": tag, "slug": slug, "variant": variant, "report": report})
    # release-details variant dirs are source ids; seed bundle ids
    # sometimes carry the upstream display name instead.
    variant_alias = {"revanced-anddea": "anddea", "jason": "jasonwu1994",
                     "slick": "slick-morphe", "heval": "heval99",
                     "venus": "venusisjaded", "rookie": "rookieenough"}
    bundles = {b["id"]: b for b in cat["bundles"]}
    for leg in cat["legs"]:
        bundle = bundles.get(leg["bundle"], {})
        cand = [r for r in records
                if _app_slug(r["slug"]) == leg["app"]
                and (r["variant"] in (leg["bundle"], leg.get("variant"))
                     or variant_alias.get(r["variant"]) == leg["bundle"]
                     or (
                         _variant_key(leg.get("variant"))
                         and _variant_key(r["variant"])
                         == _variant_key(leg.get("variant"))
                     )
                     or r["report"].get("source_name") == leg["bundle"])]
        # variant directory names are source ids; require app match above
        cand = [r for r in cand if _app_slug(r["slug"]) == leg["app"]]
        if not cand:
            continue
        r = max(cand, key=lambda x: x["tag"])
        if leg.get("patchRecordTag") and r["tag"] < leg["patchRecordTag"]:
            continue
        report = r["report"]
        bundle_tag = last_tags.get(report.get("source_name") or leg["bundle"])
        repo_url = (bundle.get("url") or "").rstrip("/")
        src_url = tag_url(repo_url, bundle.get("host", "github"), bundle_tag) if bundle_tag else repo_url
        leg["patches"] = [
            {"name": _patch_entry(n)[0], "source": report.get("source_name"),
             "sourceUrl": repo_url,
             "sourceTag": bundle_tag, "sourceTagUrl": src_url, "description": None}
            for n in report["applied_patches"]
        ]
        excluded = [{"name": name, "reason": reason}
                    for name, reason in (
                        _patch_entry(n)
                        for n in report.get("excluded_patches", []))]
        excluded += [{"name": strip_ansi(f.get("name")) or None,
                      "reason": strip_ansi(f.get("reason", ""))}
                     for f in report.get("feature_failures", [])
                     if isinstance(f, dict)]
        # feature_failures is already the union of the configured
        # exclusions and runtime outcomes (record_build_status
        # enrich_report dedupes by (name, reason) into it), while
        # excluded_patches keeps the configured list.  Concatenating
        # both double-counted dict-form exclusions
        # (youtube-music/anddea 2026.12.26.1924: 5 patches twice,
        # patchCount 65 instead of 60).  Union by (name, reason),
        # preserving order; same name with a different reason
        # (e.g. [unsupported]) is a distinct fact and stays.
        seen_excluded: set[tuple[object, object]] = set()
        unique_excluded = []
        for entry in excluded:
            key = (entry["name"], entry["reason"])
            if key not in seen_excluded:
                seen_excluded.add(key)
                unique_excluded.append(entry)
        excluded = unique_excluded
        leg["excludedPatches"] = excluded
        # Bundle-wide default-off patches are recorded on every leg
        # of the bundle (840 entries across the catalog); they are
        # not patches excluded *for this app*.  Keep the raw list
        # for provenance but summarise the split so the site does
        # not present bundle-wide defaults as per-app exclusions.
        default_off = sum(
            1 for e in excluded
            if str(e.get("reason") or "").startswith(
                "[runtime-skipped-default]"))
        leg["excludedSummary"] = {
            "total": len(excluded),
            "defaultOff": default_off,
            "other": len(excluded) - default_off,
        }
        leg["appliedPatchCount"] = len(leg["patches"])
        # Seed patch counts are static: null on 49 legs, below the
        # applied count on 4, and above the measured relevant count
        # on 27 (2026-12-27 catalog: github/amfakh seed 65 vs
        # relevant 1, slack/slick-morphe 20 vs 1).  A max(seed,
        # relevant) merge kept those inflated seeds forever.  The
        # build report is measured truth, so both counts are
        # derived deterministically from it and the seed value is
        # discarded.  relevant = applied + non-default excluded:
        # default-off entries are bundle-wide defaults recorded on
        # every leg of the bundle, not patches available for this
        # app, so they count in neither patchCount nor
        # availablePatchCount (the template displays
        # appliedPatchCount, falling back to patchCount;
        # availablePatchCount is data-only).  validate() enforces
        # the equality so a future merge cannot re-inflate them.
        relevant = leg["appliedPatchCount"] + leg["excludedSummary"]["other"]
        leg["patchCount"] = relevant or None
        leg["availablePatchCount"] = relevant or None
        leg["outputPackage"] = report.get("output_package") or leg.get("outputPackage")
        if report.get("version"):
            leg["version"] = report["version"]
        leg["patchRecordTag"] = r["tag"]
        leg["patchRecordExact"] = r["tag"] == leg.get("releaseTag")
        leg["patchRecordStatus"] = "exact" if leg["patchRecordExact"] else "stale"
        if bundle_tag:
            leg["bundleVersion"] = bundle_tag
            leg["bundleReleaseUrl"] = src_url


ARCHES = ("arm64-v8a", "armeabi-v7a", "universal", "x86_64", "x86")


def arch_of(filename: str) -> tuple[str, str]:
    low = filename.lower()
    for arch in ARCHES:
        if arch in low:
            label = "Universal" if arch == "universal" else arch
            if "clone" in low:
                label += " clone"
            return arch, label
    if "androidtv" in low or "-tv-" in low:
        return "Android TV", "Android TV用" + (" clone" if "clone" in low else "")
    return "universal", "Universal"


def _obtainium_filter_proves_leg(entry: dict, leg: dict) -> bool:
    """True when the entry's apkFilterRegEx names this leg's bundle.

    Download filenames carry the bundle/variant id
    (yuucho-tsucho-...-rushiranpise-universal-...apk), so a filter
    containing that id is structured evidence the entry belongs to
    this leg and not to a sibling leg of the same app.
    """
    try:
        filt = json.loads(entry.get("additionalSettings") or "{}").get(
            "apkFilterRegEx") or ""
    except Exception:
        return False
    keys = {_variant_key(leg["bundle"]),
            _variant_key(leg.get("variant"))} - {""}
    return any(k in _variant_key(filt) for k in keys)


def refresh_obtainium(cat: dict, obtainium_path: Path | None = None) -> None:
    """Fill missing Obtainium links from obtainium-apps.json (structured).

    Assignment is fail-closed: a candidate is used only when it is
    verified to belong to this leg, however many candidates exist.
    A parenthetical "App (Bundle)" candidate must name this leg's
    bundle/variant/name/author even when it is the only candidate
    (previously a lone "App (OtherBundle)" was assigned unchecked).
    An exact-name candidate carries no bundle evidence, so it is
    used only when the app has a single leg, or its apkFilterRegEx
    proves the leg; and one entry is never assigned to two legs.
    Real data (2026-12-27): the seed already carries Obtainium
    links on 139/140 legs and this fills exactly one exact-name
    single-leg assignment (yuucho-tsucho), so tightening the
    unverified paths breaks no existing catalog assignment.
    """
    path = obtainium_path or (ROOT / "obtainium-apps.json")
    if not path.exists():
        return
    entries = json.loads(path.read_text(encoding="utf-8")).get("apps", [])
    apps = {a["id"]: a["name"] for a in cat["apps"]}
    bundles = {b["id"]: b for b in cat.get("bundles", [])}
    legs_per_app = collections.Counter(leg["app"] for leg in cat["legs"])
    verified_by_leg: dict[int, list[dict]] = {}
    for index, leg in enumerate(cat["legs"]):
        if leg.get("obtainium"):
            continue
        name = apps.get(leg["app"], "")
        if not name:
            continue
        # Exact app name, or "App (Bundle)" only.  A bare prefix
        # match assigned e.g. a "YouTube Music (...)" entry to a
        # YouTube leg.
        bundle = bundles.get(leg["bundle"], {})
        keys = {_variant_key(leg["bundle"]),
                _variant_key(leg.get("variant")),
                _variant_key(bundle.get("name")),
                _variant_key(bundle.get("author"))} - {""}
        verified = []
        for entry in entries:
            entry_name = str(entry.get("name", ""))
            if entry_name == name:
                if legs_per_app[leg["app"]] == 1 or \
                        _obtainium_filter_proves_leg(entry, leg):
                    verified.append(entry)
            elif entry_name.startswith(name + " ("):
                if any(k in _variant_key(entry_name) for k in keys):
                    verified.append(entry)
        if len(verified) == 1:
            verified_by_leg[index] = verified
    claims = collections.Counter(
        id(v[0]) for v in verified_by_leg.values())
    for index, verified in verified_by_leg.items():
        if claims[id(verified[0])] != 1:
            continue
        payload = urllib.parse.quote(
            json.dumps(verified[0], ensure_ascii=False), safe="")
        cat["legs"][index]["obtainium"] = (
            "https://apps.obtainium.imranr.dev/redirect?r=obtainium://app/" + payload
        )


def refresh_downloads(cat: dict, token: str | None, network: bool = True) -> None:
    """Refresh APK downloads from the GitHub releases API.

    Each leg's Obtainium payload carries apkFilterRegEx; matching release
    assets become its downloads (newest release per arch, older ones kept
    only when an arch exists solely in an older release, flagged isOld).
    Without network the recorded downloads are kept and isOld recomputed.
    """
    assets = []  # (tag, published_at, name, url)
    if network:
        try:
            for page in (1, 2, 3):
                rels = http_json(
                    f"https://api.github.com/repos/{REPO}/releases?per_page=100&page={page}",
                    token,
                )
                if not rels:
                    break
                for rel in rels:
                    # Authenticated release listings include drafts.
                    # A draft is not a publication: its final APK
                    # (e.g. a VirusTotal-withheld leg) must never
                    # become a catalog download or flip a leg to OK.
                    # Draft asset URLs also carry untagged-* tags
                    # that cannot match the recorded release tag.
                    if rel.get("draft") or not rel.get("published_at"):
                        continue
                    for a in rel.get("assets", []):
                        if a["name"].endswith(".apk"):
                            assets.append((rel["tag_name"], rel.get("published_at"),
                                           a["name"], a["browser_download_url"]))
        except Exception as e:
            print(f"releases fetch failed, keeping recorded downloads: {e}", file=sys.stderr)
            assets = []
    for leg in cat["legs"]:
        filt = None
        if leg.get("obtainium"):
            try:
                payload = json.loads(urllib.parse.unquote(
                    leg["obtainium"].split("obtainium://app/", 1)[1]))
                filt = json.loads(payload["additionalSettings"]).get("apkFilterRegEx")
            except Exception:
                filt = None
        if assets and filt:
            try:
                rx = re.compile(filt)
            except re.error:
                rx = None
            if rx:
                matched = [a for a in assets if rx.search(a[2])]
                if matched:
                    newest_tag = max(a[0] for a in matched)
                    by_arch: dict[str, tuple] = {}
                    for tag, published, name, url in sorted(matched):
                        arch, label = arch_of(name)
                        key = (arch, "clone" in name.lower())
                        if key not in by_arch or tag > by_arch[key][0]:
                            by_arch[key] = (tag, published, name, url, arch, label)
                    leg["downloads"] = [
                        {"arch": arch, "label": label, "url": url,
                         "releaseTag": tag, "isOld": tag < newest_tag}
                        for tag, published, name, url, arch, label
                        in sorted(by_arch.values(), key=lambda x: x[4])
                    ]
                    leg["releaseTag"] = newest_tag
                    leg["releaseUrl"] = f"https://github.com/{REPO}/releases/tag/{newest_tag}"
                    dates = [a[1] for a in matched if a[0] == newest_tag and a[1]]
                    if dates:
                        dt = datetime.datetime.fromisoformat(dates[0].replace("Z", "+00:00"))
                        leg["updatedAt"] = dt.astimezone(JST).isoformat(timespec="seconds")
                    if leg.get("status") in (None, "Not yet built"):
                        leg["status"] = "OK"
        tags = [d.get("releaseTag") for d in leg.get("downloads", []) if d.get("releaseTag")]
        newest = max(tags) if tags else None
        if newest and not assets:
            leg["releaseTag"] = newest
            leg["releaseUrl"] = f"https://github.com/{REPO}/releases/tag/{newest}"
        for d in leg.get("downloads", []):
            d["isOld"] = bool(newest and d.get("releaseTag") and d["releaseTag"] < newest)
        if leg.get("patchRecordTag"):
            leg["patchRecordExact"] = leg["patchRecordTag"] == leg.get("releaseTag")
            leg["patchRecordStatus"] = "exact" if leg["patchRecordExact"] else "stale"


# Upstream experimental versions that must never be presented as
# the bundle-supported version (2026-12-26 TV legs: the distributed
# ajstrick81 bundle is v1.73.0, whose CLI compatible-version lists
# top out below these).  This is a regression denylist for the
# known values, not a universal experimental detector; adopting an
# experimental bundle is an owner decision.
KNOWN_EXPERIMENTAL_SUPPORTED = {
    # 2026-12-28 catalog audit: Morphe YouTube/YouTube Music seed
    # values were experimental builds above the bundle compatible
    # maximum (21.40.166 / 9.40.51 per release-details/2026.12.27.2316).
    "21.50.524",
    "9.51.51",
    "26.20.0+rc3-2026.11.02",
    "6.24.15+v16.0.1.422-allAbis",
    "6.24.15+v16.0.1.422",
    "13.2.3 build 27285",
}


def refresh_skipped_legs(cat: dict, config_path: Path | None = None) -> None:
    """Overlay intentional-skip state from my-patch-config.json.

    A ``skip_build`` leg with a recorded reason is a deliberate
    hold (paid app / oversized bundle), not "Not yet built":
    status becomes Skipped with the reason attached.  Fail-closed:
    an unreadable/malformed config raises and fails generation
    instead of silently publishing the misleading status.
    """
    path = config_path or (ROOT / "my-patch-config.json")
    raw = json.loads(path.read_text(encoding="utf-8"))
    entries = raw.get("patch_list") if isinstance(raw, dict) else None
    if not isinstance(entries, list):
        raise ValueError(f"{path}: expected an object with a patch_list array")
    skipped = {}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        if entry.get("skip_build") is True or entry.get("enabled") is False:
            reason = str(entry.get("skip_reason") or "").strip()
            app = str(entry.get("app_name") or "")
            source = str(entry.get("source") or "")
            if reason and app and source:
                skipped[(_app_slug(app), source)] = reason
    for leg in cat["legs"]:
        reason = skipped.get((leg["app"], leg["bundle"])) or skipped.get(
            (leg["app"], leg.get("variant"))
        )
        if reason:
            leg["status"] = "Skipped"
            leg["skipReason"] = reason


_PRERELEASE_RANK = {"dev": 0, "snapshot": 0, "alpha": 1, "beta": 2,
                    "preview": 2, "pre": 3, "rc": 3}


def _version_key(value: object):
    """Comparable key for composite version strings, or None.

    Only the leading dotted main version decides first, length-
    normalised with zeros ("1.2" == "1.2.0", never below).  A
    prerelease marker (rc/beta/alpha/dev/...) ranks below the
    release of the same main version.  "build N" breaks ties only
    within the same main version and prerelease state.  Numbers in
    date / "+suffix" tails ("26.16.0+rc2-2026.09.08",
    "6.24.7+v16.0.0.332-allAbis", "16.12(262370820)") never
    override the main version.  The previous key collected every
    digit run, so a large build/date number could mask a lower
    main version and "1.2" sorted below "1.2.0".
    """
    text = str(value or "").strip()
    main_match = re.search(r"\d+(?:\.\d+)*", text)
    if not main_match:
        return None
    main = tuple(int(n) for n in main_match.group(0).split("."))
    main = main + (0,) * max(0, 16 - len(main))
    tail = text[main_match.end():]
    pre_match = re.search(
        r"(?i)(dev|snapshot|alpha|beta|preview|pre|rc)[.\-]?(\d+)?", tail)
    if pre_match:
        prerelease = (_PRERELEASE_RANK[pre_match.group(1).lower()],
                      int(pre_match.group(2) or 0))
    else:
        prerelease = (4, 0)
    build_match = re.search(r"(?i)build[ \-]?(\d+)", tail)
    build = int(build_match.group(1)) if build_match else 0
    return (main, prerelease, build)


def _is_below_supported(version: object, supported: object) -> bool:
    """Single below-supported test used by finalize_legs and validate."""
    version_key = _version_key(version)
    supported_key = _version_key(supported)
    return bool(
        version_key is not None and supported_key is not None
        and version_key < supported_key)


def refresh_withheld_legs(cat: dict, details_root: Path | None = None) -> None:
    """Overlay VirusTotal-withheld state from the release archive.

    App Status already renders these legs "Withheld (VirusTotal)"
    from release-details/*/virustotal-exclusions.json; the catalog
    rendered the same leg "Not yet built", erasing the reason and
    making a fail-closed hold indistinguishable from never built.
    A leg is withheld when its newest archived exclusion is newer
    than its published release and it has no downloads.  Corrupt
    exclusion data fails generation (fail-closed), never renders
    the leg as merely unbuilt.
    """
    root = details_root or (ROOT / "release-details")
    newest: dict[tuple[str, str], tuple[str, str]] = {}
    if root.is_dir():
        for entry in sorted(root.iterdir()):
            archive = entry / "virustotal-exclusions.json"
            if not entry.is_dir() or not archive.is_file():
                continue
            data = json.loads(archive.read_text(encoding="utf-8"))
            items = data.get("exclusions") if isinstance(data, dict) else data
            if not isinstance(items, list):
                raise ValueError(f"{archive}: expected an exclusions array")
            for item in items:
                # Fail-closed: a malformed exclusion item must stop
                # generation, never be skipped silently — skipping
                # it would render a VirusTotal-held leg as merely
                # "Not yet built" and erase the hold.  All 21 items
                # in the 12 archived files are complete
                # (2026-12-27), so this breaks no normal run.
                if not isinstance(item, dict):
                    raise ValueError(
                        f"{archive}: exclusion item is not an object: "
                        f"{item!r}")
                app = str(item.get("app_name") or "").strip()
                source = str(item.get("source") or "").strip()
                reason = str(item.get("reason") or "").strip()
                if not app or not source or not reason:
                    raise ValueError(
                        f"{archive}: exclusion item missing "
                        f"app_name/source/reason: {item!r}")
                newest[(app, source)] = (entry.name, reason)
    for leg in cat["legs"]:
        if leg.get("downloads") or leg.get("status") == "Skipped":
            continue
        for (app, source), (tag, reason) in newest.items():
            if _app_slug(app) != leg["app"]:
                continue
            if source not in (leg["bundle"], leg.get("variant")) and \
                    _variant_key(source) != _variant_key(leg["bundle"]):
                continue
            if tag > str(leg.get("releaseTag") or ""):
                leg["status"] = "Withheld (VirusTotal)"
                # reason is guaranteed non-empty by the fail-closed
                # parse above; no default text masks a missing one.
                leg["withheldReason"] = reason
            break


def finalize_legs(cat: dict) -> None:
    """Last display-truth pass before validation.

    - Obtainium registration links belong only to published (OK)
      legs.  Seed data carried payload links for unreleased legs
      (skip/VT-withheld), inviting registration for an APK that
      does not exist; refresh_downloads still needs the payload
      filter earlier, so stripping happens here, after downloads
      and status overlays are final.
    - belowSupported records, in data, that the built version is
      below the bundle-supported version on record, so the site
      can say so instead of silently presenting an old build.
    """
    for leg in cat["legs"]:
        if leg.get("status") != "OK":
            leg["obtainium"] = None
        # A patch count with no build-report measurement behind it
        # is an unverified seed claim; never publish it.
        if leg.get("appliedPatchCount") is None \
                or leg.get("excludedSummary") is None:
            leg["patchCount"] = None
            leg["availablePatchCount"] = None
        leg["belowSupported"] = _is_below_supported(
            leg.get("version"), leg.get("supportedVersion"))


def validate(cat: dict) -> tuple[list[str], list[str]]:
    errs, warns = [], []
    # ANSI escapes are terminal styling, never display text.  Patch
    # records are stripped at ingestion; anything still carrying an
    # escape arrived by another route and must fail generation
    # (previous site stays live) rather than publish raw codes.
    ansi = _ansi_paths(cat)
    for path in ansi[:20]:
        errs.append(f"ANSIエスケープ混入: {path}")
    if len(ansi) > 20:
        errs.append(f"ANSIエスケープ混入: 他{len(ansi) - 20}件")
    # Patch names/reasons are display strings.  A dict-form
    # excluded_patches entry once reached the catalog as a nested
    # dict (then as its repr string); reject any non-string here
    # so a structured entry can never publish as display text.
    for leg in cat["legs"]:
        for field in ("patches", "excludedPatches"):
            for entry in leg.get(field) or []:
                if not isinstance(entry, dict):
                    errs.append(
                        f"{field}要素がdictでない: "
                        f"{leg['app']}x{leg['bundle']} {entry!r}")
                    continue
                if not isinstance(entry.get("name"), (str, type(None))):
                    errs.append(
                        f"{field} nameが文字列でない: "
                        f"{leg['app']}x{leg['bundle']} {entry.get('name')!r}")
                if field == "excludedPatches" and not isinstance(
                        entry.get("reason"), str):
                    errs.append(
                        f"excludedPatches reasonが文字列でない: "
                        f"{leg['app']}x{leg['bundle']} {entry.get('reason')!r}")
    # An exact (name, reason) duplicate in excludedPatches is a
    # double count, never two facts (youtube-music/anddea
    # 2026.12.26.1924 published 15 entries / patchCount 65 where
    # 10 / 60 was correct).  refresh_patch_records unions the two
    # source lists; this gate stops a duplicate arriving by any
    # other route.  Same name with a different reason is distinct.
    for leg in cat["legs"]:
        pairs = [(e.get("name"), e.get("reason"))
                 for e in leg.get("excludedPatches") or []
                 if isinstance(e, dict)
                 and isinstance(e.get("name"), (str, type(None)))
                 and isinstance(e.get("reason"), str)]
        for pair, n in collections.Counter(pairs).items():
            if n > 1:
                errs.append(
                    f"excludedPatches重複: {leg['app']}x{leg['bundle']} "
                    f"{pair[0]!r} x{n}")
    # リンク整合の機械検査: 捏造タグ・Obtainiumフィルタ不一致を止める
    for leg in cat["legs"]:
        for d in leg.get("downloads", []):
            m = re.search(r"/releases/download/([^/]+)/([^/]+)$", d.get("url", ""))
            if not m:
                errs.append(f"download URL形式不正: {leg['app']}x{leg['bundle']} {d.get('url')}")
            elif d.get("releaseTag") and m.group(1) != d["releaseTag"]:
                errs.append(f"downloadタグ不一致: {leg['app']}x{leg['bundle']} {m.group(1)} != {d['releaseTag']}")
        if leg.get("releaseUrl") and leg.get("releaseTag"):
            if not leg["releaseUrl"].endswith("/releases/tag/" + leg["releaseTag"]):
                errs.append(f"releaseUrl不一致: {leg['app']}x{leg['bundle']}")
        if leg.get("bundleReleaseUrl") and leg.get("bundleVersion"):
            if not leg["bundleReleaseUrl"].endswith("/" + leg["bundleVersion"]):
                errs.append(f"bundleReleaseUrl不一致: {leg['app']}x{leg['bundle']}")
        if leg.get("obtainium") and leg.get("downloads"):
            try:
                payload = json.loads(urllib.parse.unquote(
                    leg["obtainium"].split("obtainium://app/", 1)[1]))
                filt = json.loads(payload["additionalSettings"]).get("apkFilterRegEx")
            except Exception:
                filt = None
            if filt:
                names = [d["url"].rsplit("/", 1)[1] for d in leg["downloads"]]
                try:
                    if not any(re.search(filt, n) for n in names):
                        errs.append(f"Obtainiumフィルタ不一致: {leg['app']}x{leg['bundle']} {filt} vs {names}")
                except re.error:
                    errs.append(f"Obtainiumフィルタ正規表現不正: {leg['app']}x{leg['bundle']}")

    app_ids = [a["id"] for a in cat["apps"]]
    bundle_ids = [b["id"] for b in cat["bundles"]]
    for name, ids in (("app", app_ids), ("bundle", bundle_ids)):
        for dup in [i for i, n in collections.Counter(ids).items() if n > 1]:
            errs.append(f"{name} id重複: {dup}")
    pkgs = collections.defaultdict(list)
    for a in cat["apps"]:
        if a.get("package"):
            pkgs[a["package"]].append(a["name"])
        if not a.get("icon"):
            warns.append(f"アイコンなし: {a['name']}")
    for pkg, names in pkgs.items():
        if len(names) > 1 and not all("Android TV" in n or n == "Twitch" for n in names):
            errs.append(f"同じパッケージの重複: {pkg} {names}")
    repos = collections.Counter(b.get("repo") for b in cat["bundles"] if b.get("repo"))
    for repo, n in repos.items():
        if n > 1:
            errs.append(f"同じリポジトリのバンドル重複: {repo}")
    for b in cat["bundles"]:
        if b.get("host") != host_of(b.get("url")):
            errs.append(f"host不一致: {b['id']}")
        if "snapshot" in (b.get("starsSource") or "") and os.environ.get("SEARCH_SITE_STRICT"):
            errs.append(f"星がsnapshotのまま: {b['id']}")
    seen = set()
    for leg in cat["legs"]:
        key = (leg["app"], leg["bundle"], leg.get("variant"))
        if key in seen:
            errs.append(f"組み合わせ重複: {key}")
        seen.add(key)
        if leg["app"] not in app_ids or leg["bundle"] not in bundle_ids:
            errs.append(f"参照切れ: {key}")
        if leg.get("supportedVersion") in KNOWN_EXPERIMENTAL_SUPPORTED:
            errs.append(
                f"supportedVersionが既知experimental値: {key} "
                f"{leg['supportedVersion']}"
            )
        # Status/version/downloads must agree (2026-12-27: gboard
        # vortexnode rendered OK with version=null; published
        # samsung-internet/swiftkey rendered "Not yet built" from
        # a stale catalog).  Contradictions fail generation so the
        # previous site stays live instead of a wrong one.
        if leg.get("status") == "OK" and (
            not leg.get("version") or not leg.get("downloads")
        ):
            errs.append(
                f"OKなのにversion/downloadsなし: {key} "
                f"version={leg.get('version')!r} "
                f"downloads={len(leg.get('downloads') or [])}"
            )
        if leg.get("status") == "Not yet built" and leg.get("downloads"):
            errs.append(f"Not yet builtなのにdownloadsあり: {key}")
        if leg.get("status") != "OK" and leg.get("obtainium"):
            errs.append(f"未公開レッグにObtainiumリンク: {key} {leg.get('status')}")
        if leg.get("status") == "Withheld (VirusTotal)":
            if leg.get("downloads"):
                errs.append(f"Withheldなのにdownloadsあり: {key}")
            if not str(leg.get("withheldReason") or "").strip():
                errs.append(f"WithheldにwithheldReasonなし: {key}")
        expected_below = _is_below_supported(
            leg.get("version"), leg.get("supportedVersion"))
        if bool(leg.get("belowSupported")) != expected_below:
            errs.append(f"belowSupported不一致: {key}")
        applied = leg.get("appliedPatchCount")
        summary = leg.get("excludedSummary")
        if applied is not None and summary is not None:
            # Counts are derived from the build report, never a
            # seed maximum: any deviation (inflated seed included)
            # fails generation.
            expected_count = applied + summary.get("other", 0)
            for field in ("patchCount", "availablePatchCount"):
                if leg.get(field) != (expected_count or None):
                    errs.append(
                        f"{field}がbuild-report導出値と不一致: {key} "
                        f"{leg.get(field)} != {expected_count or None}")
        elif leg.get("patchCount") is not None \
                or leg.get("availablePatchCount") is not None:
            errs.append(f"patchCount未検証（build-reportなし）: {key}")
        if summary is not None:
            excluded = leg.get("excludedPatches") or []
            default_off = sum(
                1 for e in excluded
                if str(e.get("reason") or "").startswith(
                    "[runtime-skipped-default]"))
            if summary != {"total": len(excluded),
                           "defaultOff": default_off,
                           "other": len(excluded) - default_off}:
                errs.append(f"excludedSummary不一致: {key}")
        if leg.get("status") == "Skipped":
            if not str(leg.get("skipReason") or "").strip():
                errs.append(f"SkippedにskipReasonなし: {key}")
        else:
            if not leg.get("downloads"):
                warns.append(f"未リリース?: {leg['app']}×{leg['bundle']}")
            if not leg.get("patches"):
                warns.append(f"パッチ記録なし: {leg['app']}×{leg['bundle']}")
        for d in leg.get("downloads", []):
            if "isOld" not in d:
                errs.append(f"旧版フラグなし: {key} {d.get('url')}")
        if leg.get("patchRecordStatus") == "stale":
            errs.append(f"パッチ記録が古い: {key}")
    urls = [d["url"] for leg in cat["legs"] for d in leg.get("downloads", [])]
    for url, n in collections.Counter(urls).items():
        if n > 1:
            errs.append(f"ダウンロードURL重複: {url}")
    for w in warns:
        if w not in WARN_ALLOW:
            errs.append(f"許容リスト外の警告: {w}")
    # Stale WARN_ALLOW icon entries (2027-01-01 judicial finding):
    # an "アイコンなし" allowance whose app is in the catalog AND
    # now has an icon is dead weight that would silently tolerate
    # the icon vanishing again later only if re-added -- remove it.
    # Absence from the catalog is NOT an error here (the app may
    # legitimately not be catalogued yet); only a present app with
    # a present icon proves the allowance stale.
    apps_by_name = {a.get("name"): a for a in cat["apps"]}
    for w in WARN_ALLOW:
        if w.startswith("アイコンなし: "):
            app = apps_by_name.get(w[len("アイコンなし: "):])
            if app is not None and app.get("icon"):
                errs.append(f"陳腐化したWARN_ALLOW（アイコンあり）: {w}")
    return errs, warns


def fetch_play_icons(cat: dict) -> None:
    """Fill missing app icons from the Google Play page og:image."""
    for a in cat["apps"]:
        if a.get("icon") or not a.get("package"):
            continue
        # Telegram's web package is not on Play; the Play package
        # carries the same icon.
        icon_package = {"org.telegram.messenger.web": "org.telegram.messenger"}.get(
            a["package"], a["package"])
        url = f"https://play.google.com/store/apps/details?id={icon_package}"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            page = urllib.request.urlopen(req, timeout=20).read().decode("utf-8", "ignore")
            m = re.search(r'property="og:image" content="([^"]+)"', page)
            if m:
                a["icon"] = m.group(1)
                a["iconSource"] = "Google Play og:image"
                print(f"icon filled from Play: {a['name']}")
        except Exception as e:
            print(f"play icon fetch failed {a['name']}: {e}", file=sys.stderr)


def embed_icons(cat: dict) -> dict:
    """Return a copy with icons embedded as data URIs for index.html."""
    try:
        from PIL import Image
    except ImportError:
        print("Pillow unavailable; icons stay external", file=sys.stderr)
        return cat
    out = copy.deepcopy(cat)
    cache: dict[str, str | None] = {}

    def data_uri(url: str) -> str | None:
        if url in cache:
            return cache[url]
        result = None
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            raw = urllib.request.urlopen(req, timeout=20).read()
            img = Image.open(io.BytesIO(raw)).convert("RGBA")
            img.thumbnail((96, 96))
            buf = io.BytesIO()
            img.save(buf, "WEBP", quality=80)
            import base64

            result = "data:image/webp;base64," + base64.b64encode(buf.getvalue()).decode()
        except Exception as e:
            print(f"icon fetch failed {url}: {e}", file=sys.stderr)
        cache[url] = result
        return result

    import concurrent.futures

    urls = {a["icon"] for a in out["apps"] if a.get("icon")} | {
        b["avatar"] for b in out["bundles"] if b.get("avatar")
    }
    with concurrent.futures.ThreadPoolExecutor(16) as ex:
        list(ex.map(data_uri, urls))
    for a in out["apps"]:
        if a.get("icon"):
            a["icon"] = cache.get(a["icon"]) or a["icon"]
    for b in out["bundles"]:
        if b.get("avatar"):
            b["avatar"] = cache.get(b["avatar"]) or b["avatar"]
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-network", action="store_true", help="skip stars/icon fetching")
    ap.add_argument("--check", action="store_true", help="validate only, write nothing")
    args = ap.parse_args()

    seed = json.loads(SEED.read_text(encoding="utf-8"))
    cat = {
        "schemaVersion": 1,
        "generatedAt": datetime.datetime.now(JST).isoformat(timespec="seconds"),
        "source": "Morphe-AutoBuilds structured data + host APIs",
        "apps": seed["apps"],
        "bundles": seed["bundles"],
        "legs": seed["legs"],
    }
    # bundle host/repo always derived from the recorded URL
    for b in cat["bundles"]:
        b["host"] = host_of(b.get("url"))
    refresh_patch_records(cat)
    refresh_obtainium(cat)
    refresh_downloads(cat, os.environ.get("GITHUB_TOKEN"), network=not args.no_network)
    refresh_skipped_legs(cat)
    refresh_withheld_legs(cat)
    finalize_legs(cat)
    if not args.no_network:
        fetch_play_icons(cat)
        token = os.environ.get("GITHUB_TOKEN")
        today = datetime.datetime.now(JST).date().isoformat()
        for b in cat["bundles"]:
            stars = fetch_stars(b, token)
            if stars is not None:
                b["stars"] = stars
                b["starsSource"] = f"{b['host']} API (direct)"
                b["starsUpdatedAt"] = today
            else:
                print(f"WARN stars stale: {b['id']}", file=sys.stderr)

    errs, warns = validate(cat)
    print(f"apps={len(cat['apps'])} bundles={len(cat['bundles'])} legs={len(cat['legs'])}")
    for w in warns:
        print("WARN", w)
    for e in errs:
        print("ERROR", e)
    print(f"ERROR {len(errs)} / WARN {len(warns)}")
    if errs:
        print("validation failed; docs/ left untouched", file=sys.stderr)
        return 1
    # DOM参照検査: JSが触るid/classがテンプレートに実在すること（真っ白防止）
    template_text = TEMPLATE.read_text(encoding="utf-8")
    ids = set(re.findall(r'id="([^"]+)"', template_text))
    for ref in set(re.findall(r"\$\('([A-Za-z0-9_-]+)'\)", template_text)):
        if ref not in ids:
            print(f"ERROR DOM id missing: {ref}", file=sys.stderr)
            return 1
    for cls in set(re.findall(r"querySelector\('\.([A-Za-z0-9_-]+)'\)", template_text)):
        if f'class="{cls}"' not in template_text and f" {cls}" not in template_text:
            print(f"ERROR DOM class missing: {cls}", file=sys.stderr)
            return 1
    # 表示規則の機械検査（再発防止）
    for bad in ("元のパッケージ名", "Original package:"):
        if bad in template_text:
            print(f"ERROR package label present: {bad}", file=sys.stderr)
            return 1
    if '<option value="name" selected>' not in template_text:
        print("ERROR default sort is not name", file=sys.stderr)
        return 1
    if template_text.count('class="navIcon"') != 3:
        print("ERROR navIcon count != 3", file=sys.stderr)
        return 1
    for bad in ("$('navCredits').textContent", "$('navRequest').textContent",
                "$('langToggle').textContent", "Instagram"):
        if bad in template_text:
            print(f"ERROR template regression: {bad}", file=sys.stderr)
            return 1
    if '<button id="dir">昇順</button>' not in template_text:
        print("ERROR dir initial label is not 昇順", file=sys.stderr)
        return 1
    if "issues/new?template=app-request.yml" not in template_text:
        print("ERROR app-request template link missing", file=sys.stderr)
        return 1
    for need in ('class="logo" href="https://github.com/almeki876/Morphe-AutoBuilds"',
                 'id="navRequest" aria-label=', 'id="langToggle" aria-label=',
                 'id="navCredits" aria-label=', 'class="navIcon"'):
        if need not in template_text:
            print(f"ERROR header icon/link missing: {need}", file=sys.stderr)
            return 1
    if args.check:
        return 0

    DOCS.mkdir(exist_ok=True)
    catalog_tmp = DOCS / "catalog.json.tmp"
    catalog_tmp.write_text(json.dumps(cat, ensure_ascii=False, indent=1), encoding="utf-8")
    os.replace(catalog_tmp, DOCS / "catalog.json")

    html_cat = cat if args.no_network else embed_icons(cat)
    template = TEMPLATE.read_text(encoding="utf-8")
    html = template.replace("__DATA__", json.dumps(html_cat, ensure_ascii=False))
    if "__DATA__" in html:
        print("template placeholder leak", file=sys.stderr)
        return 1
    index_tmp = DOCS / "index.html.tmp"
    index_tmp.write_text(html, encoding="utf-8")
    os.replace(index_tmp, DOCS / "index.html")
    print("wrote", DOCS / "index.html", len(html), "and catalog.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
