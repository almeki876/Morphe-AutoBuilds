"""Durable, integrity-checked cache for original APK inputs."""

from __future__ import annotations

import base64
import hashlib
import logging
import os
import re
import shutil
import subprocess
import zipfile
from pathlib import Path

from github import Auth, Github
from github.GithubException import GithubException, UnknownObjectException
from src.apk_language import (
    JapaneseResourceStatus,
    contains_japanese,  # compatibility for existing integrations that patch this symbol
    inspect_japanese_resources,
)

# RC-E E-CACHE-3: one canonical cache tag. The contract constant is the
# single source of truth; previously this module's default
# (base-apk-cache-v4-ja-verified), the workflow's v2 strings and the
# contract tag named three different namespaces for the same state.
from src.apk_validation import abi_satisfied
from src.cache_contract import CACHE_CONTRACT_TAG

CACHE_TAG = os.getenv("BASE_APK_CACHE_TAG", CACHE_CONTRACT_TAG)
CACHE_DIR = Path(os.getenv("BASE_APK_CACHE_DIR", "base-apk-cache-out"))
# HQ-C-04: the asset-name suffix group accepts any suffix token, not
# just the historical {.apk,.apkm,.apks,.xapk,.zip} set -- staging
# preserves the payload's original suffix (see stage()), and the
# asset contract must still parse such names.
_ASSET_RE = re.compile(
    r"^baseapk-v2--p_([A-Za-z0-9_-]+)--v_([A-Za-z0-9_-]+)"
    r"--([0-9a-f]{64})--dp_([A-Za-z0-9_-]+)(\.[A-Za-z0-9]+)$",
    re.IGNORECASE,
)
# PDCA P-28: v3 asset names also carry the app identity and the
# manifest versionCode (``c_0`` / ``a_0`` = unknown at stage time).
# The v2 key was only (package, versionName): sibling builds that
# share both (twitch / twitch-android-tv, tv.twitch.android.app)
# were indistinguishable in the cache, restore picked a winner by
# provider rank alone, and evict() deleted both siblings. v2 assets
# remain readable (legacy migration below); new staging writes v3.
_ASSET_RE_V3 = re.compile(
    r"^baseapk-v3--p_([A-Za-z0-9_-]+)--v_([A-Za-z0-9_-]+)"
    r"--c_(0|[0-9]+)--a_(0|1[A-Za-z0-9_-]+)"
    r"--([0-9a-f]{64})--dp_([A-Za-z0-9_-]+)(\.[A-Za-z0-9]+)$",
    re.IGNORECASE,
)
# PDCA (Build All Apps run 49548484216): v3 names overflowed the
# 255-byte filename limit once the ".origin.json" sidecar was
# appended (google-recorder: 274-byte sidecar name, Errno 36 in
# Update Base APK Cache).  Base64 inflated every identity field by
# 4/3 and the full 64-hex digest cost another 32 bytes.  v4 keeps
# the same fields but stores them literally (only unsafe bytes are
# ~-escaped), truncates the digest to 32 hex chars (128 bits --
# still far beyond collision reach for cache-integrity matching;
# every consumer now prefix-compares against the full sha256), and
# caps each field: an over-cap field keeps a readable head plus a
# "~h" + 48-bit hash of the full value, so sibling/version
# discrimination survives even for absurd inputs.  The caps sum to
# a hard bound: 14 (prefix) + 48 (package) + 4+36 (version)
# + 4+10 (code) + 4+1+30 (app) + 2+32 (digest) + 5+40 (profile)
# + 8 (suffix) = 238 bytes, so name + ".origin.json" <= 250 and
# the ".<name>.part" staging temp <= 244, both under 255.
# Realistic maxima fit uncapped: longest configured package is 48
# chars, longest app 22 (25 escaped), longest profile
# (aurora-google-play-arm64-v8a-generic-v1) is 40, and version
# names such as 4.2.20261122.103639304 are 22.  v2/v3 assets stay
# readable; v5 (below) inherits these caps and the length bound.
_ASSET_FIELD = r"(?:[A-Za-z0-9._]|~-|~~|~[0-9A-Fa-f]{2}|~h[0-9a-f]{12})+"
_ASSET_RE_V4 = re.compile(
    r"^baseapk-v4--p_(" + _ASSET_FIELD + r")--v_(" + _ASSET_FIELD + r")"
    r"--c_(0|[0-9]+)--a_(0|1" + _ASSET_FIELD + r")"
    r"--([0-9a-f]{32})--dp_([A-Za-z0-9_~-]+)(\.[A-Za-z0-9]+)$",
    re.IGNORECASE,
)
# PDCA (google-recorder run 49570066169): v4's "~" escape broke the
# GitHub round-trip.  GitHub renames release-asset filenames that
# contain special / non-alphanumeric characters on upload (the same
# sanitization patch_bundle_cache RC-A A3-F2 and
# __main__._safe_artifact_part already defend against with the
# [A-Za-z0-9._-] set), so the uploaded
# "...--a_1google~-recorder--....apks" came back from the listing
# under a different name: post-upload verification failed, the
# delete target was absent from the listing, and the retry upload
# hit 422 already_exists.  v5 keeps the v4 layout, caps and 128-bit
# digest but escapes with "_" -- inside the safe set -- so a
# generated name is composed only of [A-Za-z0-9._-] and survives
# upload byte-identically: "-" -> "_m", "_" -> "__", any other
# UTF-8 byte -> "_xHH", over-cap fields keep a head plus "_h" +
# 48-bit hash.  v4 names stay readable (a locally staged v4 file
# still parses; an already-uploaded v4 asset whose "~" GitHub
# rewrote no longer parses or prefix-matches, so restore misses
# and the provider download proceeds -- fail-closed, never a wrong
# restore); only new staging writes v5.
_ASSET_FIELD_V5 = r"(?:[A-Za-z0-9.]|__|_m|_x[0-9A-Fa-f]{2}|_h[0-9a-f]{12})+"
_ASSET_RE_V5 = re.compile(
    r"^baseapk-v5--p_(" + _ASSET_FIELD_V5 + r")--v_(" + _ASSET_FIELD_V5 + r")"
    r"--c_(0|[0-9]+)--a_(0|1" + _ASSET_FIELD_V5 + r")"
    r"--([0-9a-f]{32})--dp_([A-Za-z0-9_-]+)(\.[A-Za-z0-9]+)$",
    re.IGNORECASE,
)
# Characters GitHub leaves untouched in a release-asset filename.
SAFE_ASSET_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
MAX_ASSET_NAME_BYTES = 240
PACKAGE_FIELD_CAP = 48
VERSION_FIELD_CAP = 36
APP_FIELD_CAP = 30
PROFILE_FIELD_CAP = 40
SUFFIX_CAP = 8
DIGEST_HEX_LEN = 32
# Process-local hints that let the existing call sites (which do
# not pass app/versionCode to stage()/evict()) still key assets
# correctly: restore() knows the app, and a gate rejection evicts
# in the same process that restored the asset.
_APP_HINTS: dict[tuple[str, str], str] = {}
_LAST_RESTORED: dict[tuple[str, str], str] = {}
_PACKAGE_APPS: dict[str, tuple[str, ...]] | None = None
_REMOTE_MISSES: set[tuple] = set()
# HQ-M-51 / HQ-M-50 (speed batch): the remote asset listing for one
# (repository, tag) is the same for every restore() call in a process,
# and a remote miss is a fact about the release, not about the caller.
# The old code re-fetched the release (get_repo + get_release, plus a
# full get_releases() scan when the tag was missing) and re-ran
# `gh release download` once per (candidate version x platform) call --
# up to 5 candidates in download_apks._restore_cached_candidate plus
# one _restore_cached per platform attempt in download_platform.
# _RELEASE_ASSETS memoizes the listing per process; the miss-memo file
# below carries name-determined misses across the three leg processes
# (Primary/Japan/Rescue) that share one runner and one GITHUB_RUN_ID.
_RELEASE_ASSETS: dict[tuple[str, str], list[tuple[str, str]] | None] = {}
_RELEASE_LOOKUP_FAILED = object()
_MISS_MEMO_VERSION = 1
_MISS_MEMO_MAX_ENTRIES = 5000
_REJECTIONS_FILE = "cache-rejections.json"
def _miss_key(package, version, arch=None, repository=None, app_name="", version_code=""):
    # App/code are part of the miss identity: a miss for one sibling
    # build must not suppress the other sibling's lookup (P-28).
    return (package, version, arch or "", repository or CACHE_TAG, app_name or "", version_code or "")


def _run_id() -> str:
    return os.getenv("GITHUB_RUN_ID", "")


def _miss_memo_path() -> Path:
    override = os.getenv("BASE_APK_CACHE_MISS_MEMO")
    if override:
        return Path(override)
    workspace = os.getenv("GITHUB_WORKSPACE") or "."
    return Path(workspace) / ".base-apk-cache-misses.json"


def _read_miss_memo() -> dict:
    """Run-scoped remote-miss memo entries, or {} when unusable.

    Only entries recorded under the current GITHUB_RUN_ID are trusted.
    Without a run id (local runs) there is no run scope, so the file is
    never read: a stale memo from an earlier local run must not skip a
    lookup after the remote cache was populated.
    """
    run_id = _run_id()
    if not run_id:
        return {}
    try:
        import json as _j
        data = _j.loads(_miss_memo_path().read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}  # first run of the day: no memo yet, nothing lost
    except (OSError, ValueError) as error:
        # A present-but-unreadable memo forgets every recorded miss;
        # say so instead of silently re-checking known-empty remotes.
        logging.warning("APK cache miss memo unreadable (%s); treating as empty", error)
        return {}
    if not isinstance(data, dict) or data.get("version") != _MISS_MEMO_VERSION:
        return {}
    if data.get("run_id") != run_id:
        return {}
    entries = data.get("entries")
    return entries if isinstance(entries, dict) else {}


def _miss_memo_hit(key: str) -> bool:
    return key in _read_miss_memo()


def _miss_memo_key(package, version, arch, repository, tag) -> str:
    return "\0".join(("k", repository or "", tag or "", package, version, arch or ""))


def _release_miss_memo_key(repository, tag) -> str:
    return "\0".join(("r", repository or "", tag or ""))


def _record_remote_miss(key: str) -> None:
    """Persist a name-determined remote miss for the rest of this run.

    Best-effort and run-scoped: the remote release gains no assets
    mid-run (uploads happen only in update-base-apk-cache, after the
    download legs), so a miss recorded by the Primary leg stays true
    for the Japan/Rescue legs on the same runner. Only name-determined
    outcomes are recorded (no such asset / no usable asset / no such
    release); a download that failed on bytes is NOT recorded, so a
    later leg still retries it.
    """
    run_id = _run_id()
    if not run_id:
        return
    try:
        import json as _j
        import time as _t
        path = _miss_memo_path()
        entries = _read_miss_memo()
        if key not in entries:
            entries[key] = {"recorded_at": _t.time()}
        if len(entries) > _MISS_MEMO_MAX_ENTRIES:
            def _recorded_at(item):
                value = item[1]
                return value.get("recorded_at", 0) if isinstance(value, dict) else 0
            entries = dict(sorted(entries.items(), key=_recorded_at)[-_MISS_MEMO_MAX_ENTRIES:])
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(f".{path.name}.part")
        tmp.write_text(_j.dumps({"version": _MISS_MEMO_VERSION, "run_id": run_id, "entries": entries}, indent=2) + "\n", encoding="utf-8")
        tmp.replace(path)
    except OSError as error:
        logging.warning("APK cache could not persist miss memo %s: %s", path, error)


# PDCA P-15: the cache asset listing used to be re-fetched by every
# download leg (get_repo + get_release + full get_assets() paging at
# PyGithub's default per_page=30), outside the API budget model.
# Two fixes: page at per_page=100, and share one listing snapshot
# across the run's jobs.  The ensure-draft-release job writes the
# snapshot (gh api, per_page=100) and hands it to the download legs
# as a 1-day artifact; BASE_APK_CACHE_ASSET_SNAPSHOT points at it.
# Snapshot contract (version 1):
#   {"version": 1, "run_id": str, "repository": str, "tag": str,
#    "assets": [{"name", "url", "state", "digest", "size"}, ...]}
# A snapshot is trusted only for the run/repository/tag it was taken
# for; anything else falls back to the API listing.  The same
# poison filtering applies to snapshot rows as to live assets.
ASSET_SNAPSHOT_ENV = "BASE_APK_CACHE_ASSET_SNAPSHOT"
ASSET_SNAPSHOT_VERSION = 1
# Page size for every cache-release listing (PyGithub default is 30).
LISTING_PER_PAGE = 100


def _filter_asset_rows(rows) -> list[tuple[str, str]]:
    """(name, url) pairs with poisoned entries filtered and recorded.

    Starter = interrupted upload, incomplete by definition; a digest
    contradicting the sha256 embedded in the asset name is provably
    corrupt stored bytes.  Neither may restore; both are recorded so
    the update job's sweep (and later legs) know the entry is
    poisoned.  Rows are mappings with name/url/state/digest/size.
    """
    assets = []
    for row in rows:
        name = str(row.get("name") or "")
        if not name:
            continue
        state = row.get("state")
        if isinstance(state, str) and state != "uploaded":
            logging.warning(
                "APK cache ignoring incomplete (starter) asset %s", name
            )
            record_rejection(name, "starter-asset")
            continue
        parsed = parse_asset_name(name)
        digest = str(row.get("digest") or "")
        if parsed and digest.startswith("sha256:") and not digest[7:].lower().startswith(parsed[2]):
            logging.warning(
                "APK cache ignoring digest-mismatched asset %s", name
            )
            record_rejection(name, "digest-mismatch")
            continue
        size = row.get("size")
        if size is not None and not size:
            record_rejection(name, "empty-asset")
            continue
        assets.append((name, str(row.get("url") or "")))
    return assets


def _snapshot_rows(repository: str, tag: str):
    """Asset rows from the shared snapshot, or None to use the API."""
    path = os.getenv(ASSET_SNAPSHOT_ENV)
    if not path:
        return None
    try:
        import json as _j

        payload = _j.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None  # producer job failed/skipped: API fallback
    except (OSError, ValueError) as error:
        logging.warning(
            "APK cache asset snapshot unreadable (%s); using API listing",
            error,
        )
        return None
    if not isinstance(payload, dict):
        return None
    if payload.get("version") != ASSET_SNAPSHOT_VERSION:
        return None
    if payload.get("repository") != repository or payload.get("tag") != tag:
        return None
    run_id = _run_id()
    if run_id and str(payload.get("run_id") or "") != run_id:
        # A snapshot from another run must not pose as this run's
        # listing (the cache gains assets between runs).
        return None
    rows = payload.get("assets")
    if not isinstance(rows, list) or not all(
        isinstance(row, dict) for row in rows
    ):
        return None
    return rows


def _write_asset_snapshot(repository: str, tag: str, rows) -> None:
    """Persist the listing for later processes/jobs in this run."""
    path = os.getenv(ASSET_SNAPSHOT_ENV)
    if not path:
        return
    try:
        import json as _j

        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_name(f".{target.name}.part")
        tmp.write_text(
            _j.dumps(
                {
                    "version": ASSET_SNAPSHOT_VERSION,
                    "run_id": _run_id(),
                    "repository": repository,
                    "tag": tag,
                    "assets": rows,
                }
            )
            + "\n",
            encoding="utf-8",
        )
        tmp.replace(target)
    except OSError as error:
        logging.warning(
            "APK cache could not write asset snapshot %s: %s", path, error
        )


def _remote_assets(repository: str, tag: str, token: str):
    """(name, url) pairs of one cache release, fetched at most once per process.

    Returns None when the release does not exist (a successful lookup:
    memoized in-process and, by the caller, in the run memo) and
    _RELEASE_LOOKUP_FAILED when the API call itself failed (never
    memoized: a transient failure must not pose as a miss).
    """
    cache_key = (repository, tag)
    if cache_key in _RELEASE_ASSETS:
        return _RELEASE_ASSETS[cache_key]
    rows = _snapshot_rows(repository, tag)
    if rows is not None:
        assets = _filter_asset_rows(rows)
        _RELEASE_ASSETS[cache_key] = assets
        return assets
    try:
        release = find_release(
            Github(auth=Auth.Token(token), per_page=LISTING_PER_PAGE).get_repo(
                repository
            )
        )
        if release is None:
            _RELEASE_ASSETS[cache_key] = None
            return None
        rows = [
            {
                "name": asset.name,
                "url": asset.url,
                "state": getattr(asset, "state", None),
                "digest": getattr(asset, "digest", None),
                "size": getattr(asset, "size", None),
            }
            for asset in release.get_assets()
        ]
        assets = _filter_asset_rows(rows)
    except GithubException as error:
        logging.warning("APK cache release listing failed; using providers: %s", error)
        return _RELEASE_LOOKUP_FAILED
    except Exception as error:
        logging.warning("APK cache release listing failed unexpectedly; using providers: %s", error)
        return _RELEASE_LOOKUP_FAILED
    _write_asset_snapshot(repository, tag, rows)
    _RELEASE_ASSETS[cache_key] = assets
    return assets


def _name_usable(
    name: str,
    *,
    arch: str | None,
    rejected: set[str],
    package: str = "",
    app_name: str = "",
    version_code: str | None = None,
) -> bool:
    """Name-only usability: the cheap necessary conditions of _usable_candidate.

    No bytes are read here, so this can filter a whole release listing
    before any download. The payload-ABI and SHA checks still run in
    _usable_candidate after the chosen asset arrives.
    """
    if not parse_asset_name(name):
        return False
    if name in rejected:
        return False
    if not _identity_name_usable(
        name, package=package, app_name=app_name, version_code=version_code
    ):
        return False
    if arch and arch != "universal":
        staged_arch = _profile_arch(_asset_profile(name))
        if not staged_arch or staged_arch != arch:
            return False
    return True
def _rejections_path(): return CACHE_DIR / _REJECTIONS_FILE
def load_rejections() -> dict:
    try:
        import json as _j; d=_j.loads(_rejections_path().read_text(encoding="utf-8")); return d if isinstance(d, dict) else {}
    except FileNotFoundError:
        return {}  # no rejections recorded yet
    except Exception as error:
        # A corrupt rejections file must not silently forget every
        # recorded rejection (HQ-H-16 would re-download known-bad
        # assets on every build with no trace of why).
        logging.warning("APK cache rejections file unreadable (%s); treating as empty", error)
        return {}
def record_rejection(asset_name: str, reason: str, package: str = "", version: str = "") -> None:
    """HQ-H-16: persist rejection (name+reason) so it is not re-downloaded every build."""
    try:
        import json as _j, time as _t
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        data = load_rejections(); data[asset_name] = {"reason": str(reason), "package": package, "version": version, "recorded_at": _t.time()}
        tmp = _rejections_path().with_name(".cache-rejections.json.part"); tmp.write_text(_j.dumps(data, indent=2)+"\n", encoding="utf-8"); tmp.replace(_rejections_path())
    except OSError as error:
        logging.warning("APK cache could not persist rejection for %s: %s", asset_name, error)
def is_rejected(asset_name: str) -> bool: return asset_name in load_rejections()
def _max_age_seconds() -> float:
    # Expiry is opt-in by policy env; unset means no age eviction (local
    # staging mtimes are not a trustworthy freshness signal by default).
    raw = os.getenv("BASE_APK_CACHE_MAX_AGE_DAYS")
    if not raw: return float("inf")
    try: return float(raw)*86400
    except ValueError: return float("inf")
GENERIC_PROFILE = "generic-v1"


def _enabled() -> bool:
    return os.getenv("BASE_APK_CACHE", "true").lower() not in {"0", "false", "no", "off"}


def _encode(value: str) -> str:
    return base64.urlsafe_b64encode(value.encode("utf-8")).decode("ascii").rstrip("=")


def _decode(value: str) -> str:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)).decode("utf-8")


def _escape_field(value: str) -> str:
    """Legacy v4 field encoding (read-only; see _ASSET_RE_V5 note).

    Kept so restore/evict can still prefix-search v4 assets staged
    before the "~" rename defect was found.  Never used to generate
    a name that will be uploaded.
    """
    out = []
    for byte in value.encode("utf-8"):
        char = chr(byte)
        if char.isascii() and (char.isalnum() or char in "._"):
            out.append(char)
        elif char == "-":
            out.append("~-")
        elif char == "~":
            out.append("~~")
        else:
            out.append(f"~{byte:02X}")
    return "".join(out)


def _escape_field_v5(value: str) -> str:
    """Literal v5 field encoding inside [A-Za-z0-9._-].

    ``[A-Za-z0-9.]`` pass through, ``-`` becomes ``_m`` (so a field
    can never contain the ``--`` separator), ``_`` becomes ``__``,
    and every other UTF-8 byte becomes ``_xHH`` hex.  The second
    escape character (``_``/``m``/``x``) makes the code a prefix
    code, and ``_h`` is reserved for the over-cap marker.
    """
    out = []
    for byte in value.encode("utf-8"):
        char = chr(byte)
        if char.isascii() and (char.isalnum() or char == "."):
            out.append(char)
        elif char == "-":
            out.append("_m")
        elif char == "_":
            out.append("__")
        else:
            out.append(f"_x{byte:02X}")
    return "".join(out)


def _unescape_field(value: str) -> str:
    """Inverse of the legacy v4 _escape_field; capped as-is.

    A capped field (``<head>~h<12 hex>``) is an identity token, not
    the original value: it is returned unchanged so callers compare
    it against asset_field_token() of the value they hold.
    """
    if re.search(r"~h[0-9a-f]{12}$", value):
        return value
    raw = bytearray()
    index = 0
    while index < len(value):
        char = value[index]
        if char != "~":
            raw.extend(char.encode("utf-8"))
            index += 1
        elif value[index + 1 : index + 2] == "-":
            raw.append(0x2D)
            index += 2
        elif value[index + 1 : index + 2] == "~":
            raw.append(0x7E)
            index += 2
        else:
            raw.append(int(value[index + 1 : index + 3], 16))
            index += 3
    return raw.decode("utf-8")


def _unescape_field_v5(value: str) -> str:
    """Inverse of _escape_field_v5; capped fields return as-is.

    Strict: an escape the encoder never emits raises ValueError,
    so a name GitHub (or anything else) rewrote fails to parse
    instead of decoding to a guessed identity.
    """
    if re.search(r"_h[0-9a-f]{12}$", value):
        return value
    raw = bytearray()
    index = 0
    while index < len(value):
        char = value[index]
        if char != "_":
            raw.extend(char.encode("utf-8"))
            index += 1
            continue
        marker = value[index + 1 : index + 2]
        if marker == "_":
            raw.append(0x5F)
            index += 2
        elif marker == "m":
            raw.append(0x2D)
            index += 2
        elif marker == "x":
            raw.append(int(value[index + 2 : index + 4], 16))
            index += 4
        else:
            raise ValueError(f"invalid v5 field escape in {value!r}")
    return raw.decode("utf-8")


def _cap_encoded(
    encoded: str, original: str, cap: int, *, marker: str = "_h"
) -> str:
    """Bound an encoded field to ``cap`` chars, hash-suffixed.

    The marker (``_h`` for v5, ``~h`` for legacy v4) cannot occur
    in encoder output, so capped tokens are unambiguous.  The head
    is cut on an escape boundary so the name still matches the
    field grammar.
    """
    if len(encoded) <= cap:
        return encoded
    head = encoded[: cap - 14]
    if marker == "_h":
        head = re.sub(r"_(?:x[0-9A-Fa-f]?)?$", "", head)
    else:
        head = re.sub(r"~[0-9A-Fa-f]?$", "", head)
    digest = hashlib.sha256(original.encode("utf-8")).hexdigest()[:12]
    return f"{head}{marker}{digest}"


def asset_field_token(value: str, cap: int) -> str:
    """What parse_asset_name/parse_asset_identity report for a field.

    The original value when it fits uncapped, otherwise the capped
    identity token embedded in the v5 name.
    """
    return _unescape_field_v5(
        _cap_encoded(_escape_field_v5(value), value, cap)
    )


def _legacy_asset_field_token(value: str, cap: int) -> str:
    """The capped identity token a legacy v4 name embeds."""
    return _unescape_field(
        _cap_encoded(_escape_field(value), value, cap, marker="~h")
    )


def asset_field_matches(parsed_value: str, original: str, cap: int) -> bool:
    """True when a parsed v2/v3/v4/v5 field denotes ``original``."""
    return parsed_value in (
        original,
        asset_field_token(original, cap),
        _legacy_asset_field_token(original, cap),
    )


def delivery_profile(provider: str, arch: str | None = None) -> str:
    """Identify the provider without making provider choice a language gate.

    When ``arch`` is known it is encoded in the profile: the cache key is
    otherwise only (package, version), so an armeabi-v7a download staged
    for one target could silently be restored for an arm64 build (and
    vice versa). Profiles staged before arch keying carry no arch
    segment and are treated as arch-unknown on restore.
    """
    normalized = re.sub(r"[^A-Za-z0-9_-]+", "-", provider.strip().lower()).strip("-")
    profile = f"{normalized or 'unknown'}"
    if arch and arch != "universal":
        profile += f"-{re.sub(r'[^A-Za-z0-9_-]+', '-', arch.strip().lower()).strip('-')}"
    return f"{profile}-{GENERIC_PROFILE}"


def _profile_arch(profile: str | None) -> str | None:
    """Extract the arch a staged profile was keyed with, if it has one."""
    if not profile:
        return None
    for arch in ("arm64-v8a", "armeabi-v7a"):
        if f"-{arch}-" in f"-{profile}-":
            return arch
    return None


def parse_asset_name(name: str) -> tuple[str, str, str, str] | None:
    """(package, versionName, sha256, suffix) for v2/v3/v4/v5 assets.

    The sha256 element is the full 64-hex digest for v2/v3 and its
    first 32 hex chars (128 bits) for v4/v5; consumers must
    prefix-compare it against a full digest.  Package/version are
    the original values, or the capped identity token (see
    asset_field_token) when a v4/v5 field exceeded its cap.
    """
    match = _ASSET_RE_V5.fullmatch(name)
    if match:
        try:
            package = _unescape_field_v5(match.group(1))
            version = _unescape_field_v5(match.group(2))
        except (ValueError, UnicodeDecodeError):
            return None
        return package, version, match.group(5).lower(), match.group(7).lower()
    match = _ASSET_RE_V4.fullmatch(name)
    if match:
        try:
            package = _unescape_field(match.group(1))
            version = _unescape_field(match.group(2))
        except (ValueError, UnicodeDecodeError):
            return None
        return package, version, match.group(5).lower(), match.group(7).lower()
    match = _ASSET_RE.fullmatch(name)
    if match:
        try:
            package = _decode(match.group(1))
            version = _decode(match.group(2))
        except (ValueError, UnicodeDecodeError):
            return None
        return package, version, match.group(3).lower(), match.group(5).lower()
    match = _ASSET_RE_V3.fullmatch(name)
    if not match:
        return None
    try:
        package = _decode(match.group(1))
        version = _decode(match.group(2))
    except (ValueError, UnicodeDecodeError):
        return None
    return package, version, match.group(5).lower(), match.group(7).lower()


def parse_asset_identity(name: str) -> dict | None:
    """App/versionCode identity embedded in a v3/v4/v5 asset name.

    Returns None for legacy v2 assets (no identity recorded) and a
    dict with ``app_name`` / ``version_code`` (either may be None
    when unknown at stage time) for v3/v4/v5 assets.  A capped
    v4/v5 app field reports its identity token (see
    asset_field_token).
    """
    match = _ASSET_RE_V5.fullmatch(name)
    if match:
        code = match.group(3)
        app_segment = match.group(4)
        app_name = None
        if app_segment != "0":
            try:
                app_name = _unescape_field_v5(app_segment[1:])
            except (ValueError, UnicodeDecodeError):
                app_name = None
        return {
            "app_name": app_name,
            "version_code": None if code == "0" else code,
        }
    match = _ASSET_RE_V4.fullmatch(name)
    if match:
        code = match.group(3)
        app_segment = match.group(4)
        app_name = None
        if app_segment != "0":
            try:
                app_name = _unescape_field(app_segment[1:])
            except (ValueError, UnicodeDecodeError):
                app_name = None
        return {
            "app_name": app_name,
            "version_code": None if code == "0" else code,
        }
    match = _ASSET_RE_V3.fullmatch(name)
    if not match:
        return None
    code = match.group(3)
    app_segment = match.group(4)
    app_name = None
    if app_segment != "0":
        try:
            app_name = _decode(app_segment[1:])
        except (ValueError, UnicodeDecodeError):
            app_name = None
    return {
        "app_name": app_name,
        "version_code": None if code == "0" else code,
    }


def _asset_profile(name: str) -> str | None:
    match = _ASSET_RE.fullmatch(name)
    if match:
        return match.group(4)
    match = (
        _ASSET_RE_V3.fullmatch(name)
        or _ASSET_RE_V4.fullmatch(name)
        or _ASSET_RE_V5.fullmatch(name)
    )
    return match.group(6) if match else None


def _asset_prefix(package: str, version: str) -> str:
    return f"baseapk-v2--p_{_encode(package)}--v_{_encode(version)}--"


def _v4_field(value: str, cap: int) -> str:
    """Legacy v4 field, for prefix-searching pre-v5 assets only."""
    return _cap_encoded(_escape_field(value), value, cap, marker="~h")


def _v5_field(value: str, cap: int) -> str:
    return _cap_encoded(_escape_field_v5(value), value, cap)


def _asset_prefixes(package: str, version: str) -> tuple[str, ...]:
    """Search prefixes for all asset-name generations."""
    return (
        _asset_prefix(package, version),
        f"baseapk-v3--p_{_encode(package)}--v_{_encode(version)}--",
        f"baseapk-v4--p_{_v4_field(package, PACKAGE_FIELD_CAP)}"
        f"--v_{_v4_field(version, VERSION_FIELD_CAP)}--",
        f"baseapk-v5--p_{_v5_field(package, PACKAGE_FIELD_CAP)}"
        f"--v_{_v5_field(version, VERSION_FIELD_CAP)}--",
    )


def make_asset_name(
    package: str,
    version: str,
    version_code: str | None,
    app_name: str | None,
    digest: str,
    profile: str,
    suffix: str,
) -> str:
    """The v5 asset name stage() writes; length-bounded by caps.

    ``digest`` is the full sha256 hex; only its first
    DIGEST_HEX_LEN chars (128 bits) are embedded.  Every character
    is in [A-Za-z0-9._-], the set GitHub does not rewrite on
    upload; the profile is delivery_profile output ([a-z0-9-])
    plus the "_h" cap marker, and the suffix is ".<alnum>" by
    stage()'s validation.
    """
    app_segment = (
        f"1{_v5_field(app_name, APP_FIELD_CAP)}" if app_name else "0"
    )
    code_segment = (
        version_code if version_code and version_code.isdigit() else "0"
    )
    return (
        f"baseapk-v5--p_{_v5_field(package, PACKAGE_FIELD_CAP)}"
        f"--v_{_v5_field(version, VERSION_FIELD_CAP)}"
        f"--c_{code_segment}--a_{app_segment}"
        f"--{digest[:DIGEST_HEX_LEN]}"
        f"--dp_{_cap_encoded(profile, profile, PROFILE_FIELD_CAP)}"
        f"{suffix}"
    )


def _apps_for_package(package: str) -> tuple[str, ...]:
    """Apps configured for one package (sibling detection, P-28).

    Derived from the provider configs and app metadata in the
    repository; only tv.twitch.android.app currently maps to two
    apps (twitch / twitch-android-tv). Cached per process.
    """
    global _PACKAGE_APPS
    if _PACKAGE_APPS is None:
        import json as _j

        mapping: dict[str, set[str]] = {}
        root = Path(__file__).resolve().parent.parent
        for pattern in ("apps/*/*.json", "app-metadata/*.json"):
            for path in root.glob(pattern):
                try:
                    data = _j.loads(path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    continue
                pkg = data.get("package") if isinstance(data, dict) else None
                if isinstance(pkg, str) and pkg:
                    mapping.setdefault(pkg, set()).add(path.stem)
        _PACKAGE_APPS = {
            pkg: tuple(sorted(apps)) for pkg, apps in mapping.items()
        }
    return _PACKAGE_APPS.get(package, ())


def _identity_name_usable(
    name: str,
    *,
    package: str = "",
    app_name: str = "",
    version_code: str | None = None,
) -> bool:
    """Whether an asset name's identity can serve this request.

    Known app/versionCode mismatches never serve. For a package
    shared by sibling apps, an asset whose app is unknown (legacy
    v2, or v3 staged without an app) serves only when the request
    pins the versionCode and the asset carries that exact code:
    otherwise the sibling it belongs to is unknowable from the
    name, and guessing is the P-28 defect. Such assets simply miss
    the cache and the provider download proceeds.
    """
    identity = parse_asset_identity(name)
    asset_app = identity["app_name"] if identity else None
    asset_code = identity["version_code"] if identity else None
    if asset_app and app_name and not asset_field_matches(
        asset_app, app_name, APP_FIELD_CAP
    ):
        return False
    if asset_code and version_code and asset_code != str(version_code):
        return False
    if package and len(_apps_for_package(package)) > 1:
        if asset_app and app_name:
            return asset_field_matches(asset_app, app_name, APP_FIELD_CAP)
        return bool(
            version_code and asset_code and asset_code == str(version_code)
        )
    return True


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _validate(path: Path, expected_sha256: str | None = None) -> bool:
    try:
        if not path.is_file() or path.stat().st_size <= 0 or not zipfile.is_zipfile(path):
            return False
        with zipfile.ZipFile(path) as archive:
            names = {name.replace("\\", "/").lstrip("/") for name in archive.namelist()}
            # 2026-12-11: the central directory alone does not prove
            # the payload: a truncated/corrupt entry passed while
            # its name/hash claim looked fine.  CRC-check every
            # entry; corrupt bytes never restore or stage.
            bad_entry = archive.testzip()
            if bad_entry is not None:
                logging.warning(
                    "APK cache rejected corrupt archive %s (bad entry %s)",
                    path,
                    bad_entry,
                )
                return False
        is_apk = "AndroidManifest.xml" in names
        is_split_container = any(name.casefold().endswith(".apk") for name in names)
        if not is_apk and not is_split_container:
            logging.warning("APK cache rejected non-APK archive: %s", path)
            return False
        # expected_sha256 may be the v4 128-bit prefix; a full
        # 64-hex expectation still compares exactly via startswith.
        if expected_sha256 and not _sha256(path).startswith(expected_sha256):
            logging.warning("APK cache SHA-256 mismatch: %s", path)
            return False
        return True
    except (OSError, zipfile.BadZipFile) as error:
        logging.warning("APK cache validation failed for %s: %s", path, error)
        return False


def _content_suffix(path: Path) -> str:
    """Suffix describing the payload's actual content (HQ-C-04).

    Used only when the original filename carries no suffix at all:
    a root ``AndroidManifest.xml`` is a plain APK (``.apk``); nested
    modules with no root manifest are a split container (``.apks``).
    """
    try:
        with zipfile.ZipFile(path) as archive:
            names = {
                name.replace("\\", "/").lstrip("/")
                for name in archive.namelist()
            }
    except (OSError, zipfile.BadZipFile):
        return ".apk"
    return ".apk" if "AndroidManifest.xml" in names else ".apks"


def _contains_japanese(path: Path) -> bool:
    """Real Japanese-resources gate for the cache (RC-E E-CACHE-4 / RC-C C-A8).

    Previously this logged and returned ``True`` unconditionally, so the
    ``ja-verified`` cache contract was fail-open at both stage and restore.
    Now only a positively PRESENT inspection passes; ABSENT and UNVERIFIED
    are rejected (the container inspection already examines nested modules,
    so a container is judged on its actual contents).
    """
    inspection = inspect_japanese_resources(path)
    if inspection.status is not JapaneseResourceStatus.PRESENT:
        logging.warning(
            "⚠️  Japanese resources: %s; rejecting cache asset: %s (%s)",
            inspection.status.value,
            path,
            inspection.detail,
        )
        return False
    return True


def validate_asset(path: Path) -> bool:
    parsed = parse_asset_name(path.name)
    return bool(parsed and _validate(path, parsed[2]))


def is_valid_apk_archive(path: Path) -> bool:
    """Validate provider output as a structurally sound APK archive."""
    return _validate(path)


def find_release(repo, tag: str = CACHE_TAG):
    try:
        return repo.get_release(tag)
    except UnknownObjectException:
        for release in repo.get_releases():
            if release.tag_name == tag:
                return release
    return None


def _download_with_gh(repository: str, tag: str, pattern: str) -> list[Path]:
    # HQ-M-50: `pattern` is the exact asset name to fetch, not a
    # per-version prefix -- the old prefix* form downloaded every
    # provider-profile variant of a version and validated each after
    # the bytes arrived. Callers now name-filter first and fetch one
    # asset at a time.
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    environment = os.environ.copy()
    token = environment.get("GITHUB_TOKEN") or environment.get("GH_TOKEN")
    if token:
        environment["GH_TOKEN"] = token
    try:
        result = subprocess.run(
            ["gh", "release", "download", tag, "--repo", repository, "--pattern", pattern,
             "--clobber", "--dir", str(CACHE_DIR)],
            capture_output=True, text=True, env=environment, check=False, timeout=300,
        )
    except OSError as error:
        logging.warning("gh release download could not start: %s", error)
        return []
    if result.returncode:
        logging.warning("gh release download failed (exit %d): %s", result.returncode, result.stderr.strip())
        return []
    return sorted(CACHE_DIR.glob(pattern))


def _copy_for_build(source: Path, app_name: str, version: str) -> Path:
    # HQ-C-04: keep the staged asset's suffix; only a suffix-less
    # source gets a (content-derived) one. Downstream dispatch is
    # content-based, so the preserved name cannot misjudge the file.
    suffix = source.suffix.lower() or _content_suffix(source)
    safe_app = re.sub(r"[^A-Za-z0-9._-]+", "-", app_name).strip("-") or "app"
    safe_version = re.sub(r"[^A-Za-z0-9._-]+", "-", version).strip("-") or "unknown"
    target = Path(f"cached-{safe_app}-v{safe_version}{suffix}")
    temporary = target.with_name(f".{target.name}.part")
    shutil.copy2(source, temporary)
    temporary.replace(target)
    return target


def _candidate_sort_key_name(name: str):
    # HQ-M-22: provider-aware winner first, name only as tiebreak.
    from src.cache_policy import provider_rank
    return (provider_rank(_asset_profile(name)), name)


def _candidate_sort_key(path: Path):
    return _candidate_sort_key_name(path.name)
def _candidate_sort_key_legacy(path: Path) -> str:
    # RC-E E-CACHE-1: the winner among same-(package, version) candidates
    # used to be newest LOCAL mtime — runner- and download-order-dependent,
    # so the same request could restore different bytes on different runs.
    # The asset name embeds the payload SHA-256, so ordering by name is a
    # deterministic, run-independent tie-break.
    return path.name


def _payload_abis(path: Path) -> set[str]:
    """Native-library ABIs actually present in the archive payload.

    Reads ``lib/<abi>/`` entries from the archive itself. An empty set
    means the payload carries no native libraries (arch-neutral) or is
    a split container whose members live one level down; neither
    contradicts an arch claim.
    """
    try:
        with zipfile.ZipFile(path) as archive:
            abis: set[str] = set()
            for name in archive.namelist():
                parts = name.replace("\\", "/").split("/")
                if len(parts) >= 2 and parts[0] == "lib" and parts[1]:
                    abis.add(parts[1])
            return abis
    except (OSError, zipfile.BadZipFile):
        return set()


def _usable_candidate(
    path: Path, *, arch: str | None = None, prevalidated: bool = False
) -> bool:
    if not parse_asset_name(path.name):
        return False
    if is_rejected(path.name):
        logging.warning("APK cache skipped %s: recorded rejection", path.name); return False
    try:
        import time as _t
        from src.cache_policy import is_expired
        if is_expired(_t.time()-path.stat().st_mtime, max_age_seconds=_max_age_seconds()):
            logging.warning("APK cache skipped %s: stale (expired by policy)", path.name); return False
    except OSError as error:
        logging.warning("APK cache skipped %s: could not stat staged file: %s", path.name, error); return False
    staged_arch = _profile_arch(_asset_profile(path.name))
    if arch and arch != "universal" and not staged_arch:
        # RC-C C-A9: arch-unknown (pre-keying) assets used to be restored
        # for ANY target arch; the downstream ABI gate only catches files
        # whose native libs are exclusively wrong-arch. Fail closed: an
        # asset that cannot prove its arch does not serve a specific-arch
        # request.
        logging.warning(
            "APK cache skipped %s: arch unknown, requested %s",
            path.name,
            arch,
        )
        return False
    if arch and arch != "universal" and staged_arch and staged_arch != arch:
        logging.warning(
            "APK cache skipped %s: staged for %s, requested %s",
            path.name,
            staged_arch,
            arch,
        )
        return False
    # RC-D E3: the name is only a claim. A payload whose native
    # libraries contradict the claimed arch (staged profile, else the
    # requested arch) is not usable for that arch, however the asset
    # was named -- the mismatch otherwise surfaces only at the far
    # downstream ABI gate, after the cache has reported a hit.
    claimed_arch = staged_arch or (
        arch if arch and arch != "universal" else None
    )
    if claimed_arch:
        payload_abis = _payload_abis(path)
        # W1-26: share the gate's ABI rule (``abi_satisfied``) so legacy
        # armeabi libraries satisfy an armeabi-v7a claim here too,
        # instead of this check contradicting the downstream gate.
        if payload_abis and not abi_satisfied(payload_abis, claimed_arch):
            logging.warning(
                "APK cache skipped %s: payload ABIs %s contradict "
                "claimed arch %s",
                path.name,
                sorted(payload_abis),
                claimed_arch,
            )
            return False
    return True if prevalidated else validate_asset(path)


def _manifest_code_matches(path: Path, version_code: str) -> bool:
    """True when the payload manifest carries exactly this code.

    Used when the asset name cannot prove the code (legacy v2 or
    unknown-at-stage v3) but the request pins one: the name is a
    claim, the manifest is the evidence. An unreadable manifest
    does not match (fail closed for this candidate only; other
    candidates and the provider download still proceed).
    """
    identity = parse_asset_identity(path.name)
    if identity and identity["version_code"]:
        return identity["version_code"] == str(version_code)
    try:
        from src import apk_identity

        return apk_identity.read_identity(path).version_code == str(version_code)
    except Exception:
        return False


def has_cached(
    package: str,
    version: str,
    app_name: str,
    *,
    arch: str | None = None,
    version_code: str | None = None,
) -> bool:
    """Name-only cache existence check; downloads no bytes.

    The cache-first hybrid (2026-12-26) must know whether an older
    compatible version is cached before it spends a provider round
    on the bundle-specified latest version, without restoring (and
    recording provenance for) the older bytes it may never publish.
    This mirrors restore()'s name-level usability rules (prefix,
    identity, arch profile, recorded rejections) over the local
    staging dir and the memoized remote listing.  A True here is
    not a guarantee restore() will succeed -- the bytes still pass
    every integrity and identity gate there -- and a False on a
    listing failure simply keeps the caller on its normal path.
    """
    if not _enabled() or not package or not version:
        return False
    prefixes = _asset_prefixes(package, version)
    rejected = set(load_rejections())
    if CACHE_DIR.exists():
        for prefix in prefixes:
            for candidate in CACHE_DIR.glob(f"{prefix}*"):
                if candidate.is_file() and _name_usable(
                    candidate.name,
                    arch=arch,
                    rejected=rejected,
                    package=package,
                    app_name=app_name,
                    version_code=version_code,
                ):
                    return True
    repository = os.getenv("BASE_APK_CACHE_REPOSITORY") or os.getenv(
        "GITHUB_REPOSITORY"
    )
    token = os.getenv("GITHUB_TOKEN")
    if not token or not repository:
        return False
    listing = _remote_assets(repository, CACHE_TAG, token)
    if not listing:
        return False
    return any(
        any(name.startswith(prefix) for prefix in prefixes)
        and _name_usable(
            name,
            arch=arch,
            rejected=rejected,
            package=package,
            app_name=app_name,
            version_code=version_code,
        )
        for name, _url in listing
    )


def restore(
    package: str,
    version: str,
    app_name: str,
    *,
    arch: str | None = None,
    version_code: str | None = None,
) -> Path | None:
    """Restore an exact, integrity-checked cache asset.

    ``version_code`` (when the caller resolved one) and ``app_name``
    discriminate sibling builds sharing package+versionName
    (P-28); assets whose recorded identity contradicts either never
    serve, and ambiguous legacy assets for a shared package miss
    instead of guessing.
    """
    if not _enabled() or not package or not version:
        return None
    if app_name:
        _APP_HINTS[(package, version)] = app_name
    prefixes = _asset_prefixes(package, version)
    if CACHE_DIR.exists():
        local = [
            candidate
            for prefix in prefixes
            for candidate in CACHE_DIR.glob(f"{prefix}*")
        ]
        for candidate in sorted(local, key=_candidate_sort_key):
            if not _identity_name_usable(
                candidate.name,
                package=package,
                app_name=app_name,
                version_code=version_code,
            ):
                continue
            if not validate_asset(candidate):
                # Provably corrupt local bytes: delete instead of
                # leaving poison in the staging dir to be re-checked
                # (and potentially re-uploaded) on every later run.
                logging.warning(
                    "APK cache deleting corrupt staged asset %s",
                    candidate.name,
                )
                record_rejection(candidate.name, "corrupt-local", package, version)
                candidate.unlink(missing_ok=True)
                continue
            if _usable_candidate(candidate, arch=arch, prevalidated=True):
                if version_code and not _manifest_code_matches(
                    candidate, version_code
                ):
                    continue
                _LAST_RESTORED[(package, version)] = candidate.name
                restored = _copy_for_build(candidate, app_name, version)
                logging.info("📦 APK cache hit (local): %s %s profile=%s", package, version, _asset_profile(candidate.name))
                return restored

    repository = os.getenv("BASE_APK_CACHE_REPOSITORY") or os.getenv("GITHUB_REPOSITORY")
    key = _miss_key(
        package, version, arch, repository, app_name, version_code or ""
    )
    if key in _REMOTE_MISSES:
        return None
    memo_key = _miss_memo_key(
        package,
        version,
        f"{arch or ''}|{app_name}|{version_code or ''}",
        repository,
        CACHE_TAG,
    )
    if _miss_memo_hit(memo_key):
        _REMOTE_MISSES.add(key)
        return None
    release_memo_key = _release_miss_memo_key(repository, CACHE_TAG)
    if _miss_memo_hit(release_memo_key):
        _REMOTE_MISSES.add(key)
        return None
    token = os.getenv("GITHUB_TOKEN")
    if not token or not repository:
        _REMOTE_MISSES.add(key)
        return None

    # HQ-M-51: one release listing per process, name-filtered before any
    # byte moves. The old code paid get_repo + get_release (+ a full
    # get_releases() scan when the tag was missing) + a `gh release
    # download` of every prefix match, once per candidate version and
    # once per platform attempt -- on a full run with moved versions
    # that was all miss cost, repeated ~5x per leg-process and 3x per
    # leg (Primary/Japan/Rescue). A miss is now decided from the
    # listing alone, and a hit downloads only the best-ranked asset.
    listing = _remote_assets(repository, CACHE_TAG, token)
    if listing is _RELEASE_LOOKUP_FAILED:
        _REMOTE_MISSES.add(key)
        return None
    if listing is None:
        _REMOTE_MISSES.add(key)
        _record_remote_miss(release_memo_key)
        return None
    rejected = set(load_rejections())
    prefix_matches = [
        item
        for item in listing
        if any(item[0].startswith(prefix) for prefix in prefixes)
    ]
    matches = [
        item for item in prefix_matches
        if _name_usable(
            item[0],
            arch=arch,
            rejected=rejected,
            package=package,
            app_name=app_name,
            version_code=version_code,
        )
    ]
    if not matches:
        # Name-determined miss: no asset for this version at all, or
        # every such asset is unusable by name (wrong arch/profile or
        # recorded rejection). No bytes are fetched; record it for the
        # rest of this run so the Japan/Rescue legs skip the lookup.
        _REMOTE_MISSES.add(key)
        _record_remote_miss(memo_key)
        return None
    for name, url in sorted(matches, key=lambda item: _candidate_sort_key_name(item[0])):
        candidate = None
        via_api = False
        downloaded = _download_with_gh(repository, CACHE_TAG, name)
        if downloaded:
            candidate = downloaded[0]
        else:
            try:
                from src.downloader import download_resource
                candidate = download_resource(
                    url,
                    name=name,
                    headers={
                        "Accept": "application/octet-stream",
                        "Authorization": f"Bearer {token}",
                        "X-GitHub-Api-Version": "2022-11-28",
                    },
                )
                via_api = True
            except Exception as error:
                logging.warning("APK cache asset download failed: %s", error)
                continue
        if version_code and not _manifest_code_matches(candidate, version_code):
            if not validate_asset(candidate) or via_api:
                candidate.unlink(missing_ok=True)
            continue
        if not _usable_candidate(candidate, arch=arch):
            # Byte-corrupt downloads are never usable for any arch:
            # drop them instead of leaving poisoned bytes in the
            # local staging dir to be re-hashed on every later
            # restore. A gh download that is a valid archive for
            # another arch stays staged (another leg may use it); an
            # API download is a temp file outside the cache dir and
            # is always removed.
            if not validate_asset(candidate) or via_api:
                candidate.unlink(missing_ok=True)
            continue
        _LAST_RESTORED[(package, version)] = name
        restored = _copy_for_build(candidate, app_name, version)
        if via_api:
            # HQ-M-50 (population timing): a hit fetched over the API
            # used to vanish with its temp file, so the next leg
            # re-downloaded the same bytes. Stage the validated bytes
            # locally under their asset name so the Japan/Rescue
            # legs hit the local dir with no network.
            try:
                CACHE_DIR.mkdir(parents=True, exist_ok=True)
                staged = CACHE_DIR / name
                if not staged.exists():
                    shutil.copy2(candidate, staged)
            except OSError as error:
                logging.warning("APK cache could not stage %s locally: %s", name, error)
            candidate.unlink(missing_ok=True)
        logging.info("📦 APK cache hit (GitHub): %s %s profile=%s", package, version, _asset_profile(name))
        return restored
    # Every matching asset downloaded but none usable (bytes-level
    # failure): do NOT disk-memoize -- a later leg retries the
    # download, which may succeed after a transient truncation.
    _REMOTE_MISSES.add(key)
    return None


def evict(
    package: str,
    version: str,
    reason: str = 'gate-rejected',
    *,
    app_name: str | None = None,
    version_code: str | None = None,
    asset_name: str | None = None,
) -> int:
    """Remove locally staged assets for one (package, version) key.

    Used when a gate rejects a cache-restored file: without eviction
    the same poisoned asset would be restored again on every later
    build and fail identically forever. Only the local staging
    directory is cleaned (remote release assets are immutable from
    here); a rejected remote asset is still re-checked -- and
    re-rejected -- by the caller's gate on each restore, so the
    build can always fall through to a fresh provider download.
    Returns the number of files removed.

    Eviction is identity-scoped (P-28): an explicit ``asset_name``
    wins, then the asset this process actually restored for the
    key, then app/versionCode filtering. For a package shared by
    sibling apps with no identity to scope by, nothing is evicted
    rather than deleting the healthy sibling's cache along with
    the poisoned one; the ambiguous legacy assets are already
    unusable for shared packages (see _identity_name_usable), so
    they cannot be restored again either.
    """
    if not package or not version:
        return 0
    prefixes = _asset_prefixes(package, version)
    target = asset_name or _LAST_RESTORED.get((package, version))
    shared = len(_apps_for_package(package)) > 1

    def in_scope(name: str) -> bool:
        if not any(name.startswith(prefix) for prefix in prefixes):
            return False
        if target:
            return name == target
        if app_name or version_code:
            return _identity_name_usable(
                name,
                package=package,
                app_name=app_name or "",
                version_code=version_code,
            ) and parse_asset_identity(name) is not None
        return not shared

    if shared and not target and not app_name and not version_code:
        logging.warning(
            "🗑️  APK cache eviction for shared package %s %s has no "
            "app/versionCode identity; refusing to evict sibling "
            "assets blindly",
            package,
            version,
        )
        return 0
    removed = 0
    if CACHE_DIR.exists():
        for candidate in CACHE_DIR.iterdir():
            if candidate.is_file() and in_scope(candidate.name):
                record_rejection(candidate.name, reason, package, version)
                candidate.unlink(missing_ok=True)
                removed += 1
    if removed:
        logging.warning(
            "🗑️  Evicted %d poisoned APK cache asset(s) for %s %s",
            removed,
            package,
            version,
        )
    # 2026-12-11: local eviction alone left the poisoned remote
    # asset in the draft, re-downloaded and re-rejected every run.
    # Best-effort remote deletion; failure never fails the build
    # (the recorded rejection still blocks restore locally, and the
    # update job sweeps digest-mismatched/starter assets).
    token = os.getenv("GITHUB_TOKEN")
    repository = os.getenv("BASE_APK_CACHE_REPOSITORY") or os.getenv(
        "GITHUB_REPOSITORY"
    )
    if token and repository:
        try:
            release = find_release(
                Github(auth=Auth.Token(token), per_page=LISTING_PER_PAGE).get_repo(repository)
            )
            if release is not None:
                for asset in release.get_assets():
                    if in_scope(asset.name):
                        record_rejection(
                            asset.name, reason, package, version
                        )
                        asset.delete_asset()
                        removed += 1
                        logging.warning(
                            "🗑️  Deleted poisoned remote APK cache "
                            "asset %s",
                            asset.name,
                        )
        except Exception as error:
            logging.warning(
                "APK cache remote eviction failed for %s %s: %s",
                package,
                version,
                error,
            )
    return removed

def stage(
    path: Path,
    package: str,
    version: str,
    provider: str,
    *,
    arch: str | None = None,
    app_name: str | None = None,
    version_code: str | None = None,
) -> Path | None:
    """Stage an integrity-checked provider APK.

    The v5 asset name records the app and the manifest versionCode
    (P-28). Callers that know them pass them explicitly; otherwise
    the app is taken from this process's restore() hint or derived
    when the package maps to exactly one app, and the code is read
    from the payload manifest on a best-effort basis. Unknown
    identity is recorded as unknown, never guessed.
    """
    if not _enabled() or not package or not version or not _validate(path):
        return None
    digest = _sha256(path)
    # HQ-C-04: never force-rename an unknown suffix to ".apk" -- that
    # manufactured names claiming a container was a plain APK (and,
    # reversed, hid genuine APKs behind container names). Keep the
    # original suffix; a suffix-less payload gets a content-derived
    # one. Content-based dispatch downstream makes the name advisory.
    suffix = path.suffix.lower() or _content_suffix(path)
    if len(suffix) > SUFFIX_CAP or not re.fullmatch(r"\.[A-Za-z0-9]+", suffix):
        # An absurd suffix would break the name-length budget; the
        # content-derived suffix keeps the asset parseable (the
        # payload dispatch is content-based, HQ-C-04).
        suffix = _content_suffix(path)
    profile = delivery_profile(provider, arch)
    resolved_app = app_name or _APP_HINTS.get((package, version))
    if not resolved_app:
        apps = _apps_for_package(package)
        resolved_app = apps[0] if len(apps) == 1 else None
    resolved_code = str(version_code) if version_code else None
    if not resolved_code:
        try:
            from src import apk_identity

            identity = apk_identity.read_identity(path)
            if identity.package_name == package and identity.version_code:
                resolved_code = identity.version_code
        except Exception:
            resolved_code = None
    asset_name = make_asset_name(
        package, version, resolved_code, resolved_app, digest, profile, suffix
    )
    if len(asset_name.encode("utf-8")) > MAX_ASSET_NAME_BYTES:
        # Unreachable by construction (field caps); never create a
        # name whose ".origin.json" sidecar could exceed 255 bytes.
        logging.warning(
            "APK cache refusing over-long asset name (%d bytes): %s",
            len(asset_name.encode("utf-8")),
            asset_name,
        )
        return None
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    target = CACHE_DIR / asset_name
    if not target.exists():
        temporary = target.with_name(f".{target.name}.part")
        shutil.copy2(path, temporary)
        temporary.replace(target)
    logging.info("📥 Staged integrity-checked APK cache candidate: %s %s (%s, profile=%s)", package, version, provider, profile)
    return target
