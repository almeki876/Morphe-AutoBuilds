"""
Download all tools (CLI/patches) listed in sources/*.json in one go.
They are placed under tools/<source_name>/.
Each build job obtains this directory from the cache and uses it.
"""
import hashlib
import json
import logging
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse

sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)

# patches-list.json path for sources whose release assets have no metadata.
# The URL must always be built from the release tag of the bundle that was
# actually resolved and fetched.
PATCHES_LIST_FILES: dict[str, str] = {
    "rushiranpise-universal": "patches-list.json",
    # さき decision 2026-12-11: youtube/youtube-music Morphe selection
    # is dynamic from the bundle's own patches-list.json. The former
    # hand-written patches/youtube*-morphe.txt allowlists went stale
    # against the floating bundle (13 renamed/merged/removed names,
    # silently skipped by the CLI) and are deleted.
    "morphe": "patches-list.json",
}

SOURCES_DIR = pathlib.Path("sources")
TOOLS_DIR   = pathlib.Path("tools")
PATCH_CONFIG_PATH = pathlib.Path("my-patch-config.json")


def tagged_patches_list_url(
    user: str,
    repo: str,
    release_tag: str,
    metadata_path: str,
) -> str:
    """Build a raw URL pinned to the same release tag as the patch bundle."""
    release_tag = release_tag.strip()
    metadata_path = metadata_path.strip("/")
    if not release_tag:
        raise ValueError("A resolved patch bundle release tag is required")
    if not metadata_path or any(part in ("", ".", "..") for part in metadata_path.split("/")):
        raise ValueError(f"Invalid patches-list path: {metadata_path!r}")

    owner = urllib.parse.quote(user.strip(), safe="")
    repository = urllib.parse.quote(repo.strip(), safe="")
    tag = urllib.parse.quote(release_tag, safe="")
    path = "/".join(
        urllib.parse.quote(part, safe="") for part in metadata_path.split("/")
    )
    return (
        f"https://raw.githubusercontent.com/{owner}/{repository}/"
        f"refs/tags/{tag}/{path}"
    )


def download_asset(url: str, dest: pathlib.Path, retries: int = 3, token: str = "") -> bool:
    """Download an asset atomically so a failed attempt never leaves a valid-looking file."""
    for attempt in range(1, retries + 1):
        part_file: pathlib.Path | None = None
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
            fd, part_name = tempfile.mkstemp(
                prefix=f".{dest.name}.", suffix=".part", dir=dest.parent
            )
            os.close(fd)
            part_file = pathlib.Path(part_name)
            cmd = ["curl", "-fsSL", "--retry", "3", "--retry-delay", "5"]
            config = ""
            if token:
                # AC-06: credentials travel via curl's stdin config,
                # never in argv (visible in the process list).
                cmd += ["--config", "-"]
                config = f'header = "Authorization: token {token}"\n'
            cmd += [url, "-o", str(part_file)]
            result = subprocess.run(cmd, capture_output=True, text=True, input=config)
            if result.returncode == 0 and part_file.stat().st_size > 0:
                part_file.replace(dest)
                logging.info(f"  ✅ {dest.name} ({dest.stat().st_size:,} bytes)")
                return True
            detail = result.stderr.strip()
            logging.warning(
                f"  ⚠️  attempt {attempt}: curl exit={result.returncode}"
                + (f" stderr={detail}" if detail else "")
            )
        except Exception as e:
            logging.warning(f"  ⚠️  attempt {attempt}: {e}")
        finally:
            if part_file is not None:
                part_file.unlink(missing_ok=True)
        if attempt < retries:
            time.sleep(10 * attempt)
    logging.error(f"  ❌ failed after {retries} attempts: {url}")
    return False

def hash_file(path: pathlib.Path, algorithm: str) -> str:
    """Compute a hex digest, mirroring scripts/install_google_play_clients."""
    digest = hashlib.new(algorithm)
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


# Checksum sidecar files published next to a release asset, mapped to the
# digest algorithm they carry: "<asset>.sha256" and friends.  MD5 is not
# an accepted digest anywhere (W1-20/C5-12): a collision makes the
# "verified" label false, so .md5 sidecars and MD5SUMS files are ignored
# rather than treated as verification.
CHECKSUM_SUFFIX_ALGORITHMS = {
    ".sha256": "sha256",
    ".sha256sum": "sha256",
    ".sha512": "sha512",
}

# Aggregate checksum files that list one "<digest>  <filename>" line per asset.
AGGREGATE_CHECKSUM_NAMES = {
    "checksums.txt",
    "checksums",
    "checksum.txt",
    "sha256sums",
    "sha256sums.txt",
    "sha512sums",
    "sha512sums.txt",
}

_ALGORITHM_BY_DIGEST_LENGTH = {64: "sha256", 128: "sha512"}

# Digest algorithms strong enough to call an asset verified.
_STRONG_DIGEST_ALGORITHMS = {"sha256", "sha512"}


def unverified_patch_assets(
    wanted_names: list[str],
    expected_digests: dict[str, tuple[str, str]],
) -> list[str]:
    """Wanted patch-bundle assets with no strong published digest.

    Patch bundles are executable patch code applied to every APK, so
    for the release path an asset without a sha256/sha512 digest
    (release sidecar, aggregate checksum file, or the GitHub API
    digest) is not "used with a warning" — it is refused (W1-20/C5-12,
    C10-04).
    """
    return [
        name
        for name in wanted_names
        if expected_digests.get(name, (None, None))[0]
        not in _STRONG_DIGEST_ALGORITHMS
    ]


def _parse_checksum_lines(text: str) -> list[tuple[str, str]]:
    """Parse (filename, digest) pairs from checksum file content.

    Handles the standard "<digest>  <filename>" / "<digest> *<filename>"
    layout as well as bare digest lines (returned with an empty filename).
    """
    pairs: list[tuple[str, str]] = []
    for line in text.splitlines():
        parts = line.strip().split()
        if not parts:
            continue
        digest = parts[0].strip().lower()
        if len(digest) not in _ALGORITHM_BY_DIGEST_LENGTH or any(
            char not in "0123456789abcdef" for char in digest
        ):
            continue
        filename = ""
        if len(parts) > 1:
            filename = pathlib.PurePath(parts[1].lstrip("*")).name
        pairs.append((filename, digest))
    return pairs


def expected_asset_digests(
    assets: list[dict],
    wanted_names: list[str],
    dest_dir: pathlib.Path,
) -> dict[str, tuple[str, str]]:
    """Resolve published digests for wanted assets from the same release.

    Sources: a per-asset checksum sidecar (``<asset>.sha256`` etc.), an
    aggregate checksum file (``checksums.txt`` / ``SHA256SUMS`` style), and
    the ``digest`` field the GitHub API reports for the asset itself.  When
    a checksum file and the API digest disagree for the same asset, the API
    digest wins: GitHub computes it from the stored asset bytes, while a
    checksum file is author-supplied text that can go stale (rushiranpise's
    SHA256SUMS.txt, for example, lists the hash of a local build-output
    path rather than of the uploaded asset, which excluded the whole
    source in run 45110765179).  Returns
    ``{asset_name: (algorithm, hex_digest)}``; assets with no published
    digest are simply absent from the result.
    """
    expected: dict[str, tuple[str, str]] = {}
    wanted = set(wanted_names)

    checksum_assets: list[tuple[str, str, str]] = []  # (target, algorithm, url)
    aggregate_assets: list[tuple[str, str]] = []  # (name, url)
    for asset in assets:
        aname = str(asset.get("name") or "")
        url = str(asset.get("browser_download_url") or "")
        if not url:
            continue
        lowered = aname.lower()
        for suffix, algorithm in CHECKSUM_SUFFIX_ALGORITHMS.items():
            if lowered.endswith(suffix):
                target = aname[: -len(suffix)]
                if target in wanted:
                    checksum_assets.append((target, algorithm, url))
                break
        else:
            if lowered in AGGREGATE_CHECKSUM_NAMES:
                aggregate_assets.append((aname, url))

    if checksum_assets or aggregate_assets:
        with tempfile.TemporaryDirectory(
            prefix=".checksums.", dir=dest_dir
        ) as temp_dir:
            temp_root = pathlib.Path(temp_dir)
            for target, algorithm, url in checksum_assets:
                sidecar = temp_root / f"{target}.checksum"
                if not download_asset(url, sidecar):
                    logging.warning(
                        f"  ⚠️  could not download checksum file for {target}; "
                        "treating the asset as unverified"
                    )
                    continue
                try:
                    pairs = _parse_checksum_lines(
                        sidecar.read_text(encoding="utf-8", errors="replace")
                    )
                except OSError as error:
                    logging.warning(
                        f"  ⚠️  could not read checksum file for {target}: {error}"
                    )
                    continue
                for _filename, digest in pairs:
                    expected[target] = (algorithm, digest)
                    break
            for name, url in aggregate_assets:
                listing = temp_root / name
                if not download_asset(url, listing):
                    logging.warning(
                        f"  ⚠️  could not download checksum file {name}; "
                        "ignoring it"
                    )
                    continue
                try:
                    pairs = _parse_checksum_lines(
                        listing.read_text(encoding="utf-8", errors="replace")
                    )
                except OSError as error:
                    logging.warning(
                        f"  ⚠️  could not read checksum file {name}: {error}"
                    )
                    continue
                for filename, digest in pairs:
                    if filename in wanted and filename not in expected:
                        algorithm = _ALGORITHM_BY_DIGEST_LENGTH[len(digest)]
                        expected[filename] = (algorithm, digest)

    for asset in assets:
        aname = str(asset.get("name") or "")
        if aname not in wanted:
            continue
        digest_field = str(asset.get("digest") or "").strip()
        if not digest_field.startswith("sha256:"):
            continue
        candidate = digest_field.split(":", 1)[1].strip().lower()
        if len(candidate) != 64 or any(
            char not in "0123456789abcdef" for char in candidate
        ):
            continue
        published = expected.get(aname)
        if published is None:
            expected[aname] = ("sha256", candidate)
        elif published[0] == "sha256" and published[1].lower() != candidate:
            logging.warning(
                f"  ⚠️  the checksum published for {aname} ({published[1]}) "
                f"disagrees with the GitHub API digest ({candidate}); "
                "trusting the API digest, which GitHub computes from the "
                "stored asset bytes"
            )
            expected[aname] = ("sha256", candidate)
    return expected


def verify_asset_checksum(
    path: pathlib.Path, expected: tuple[str, str]
) -> bool:
    algorithm, expected_hex = expected
    return hash_file(path, algorithm).lower() == expected_hex.lower()


def apply_tool_manifest(
    expected_digests: dict[str, tuple[str, str]],
    wanted_names: list[str],
    user: str,
    repo: str,
) -> str | None:
    """Pin a manifest-covered repo's digests to the in-repo values.

    Returns an error string when a wanted asset is not pinned (fail
    closed: an unpinned executable from a pinned repo must not slip
    through), or None when the repo is not covered by
    tools-manifest.json or every wanted asset is pinned.  On success
    the manifest digest *replaces* any release-published digest: the
    manifest is reviewed in-repo, while a published checksum is only
    as trustworthy as the release it ships with (audit M-18).
    """
    from src import tool_manifest

    pin = tool_manifest.tool_for_repo(user, repo)
    if pin is None:
        return None
    for aname in wanted_names:
        asset = pin.assets.get(aname)
        if asset is None:
            return (
                f"{user}/{repo}@{pin.version}: asset {aname} is not pinned "
                "in tools-manifest.json; refusing to use an unpinned executable"
            )
        published = expected_digests.get(aname)
        if published is not None and published[1].lower() != asset.sha256:
            logging.warning(
                f"  ⚠️  published digest for {aname} disagrees with "
                "tools-manifest.json; trusting the in-repo manifest"
            )
        expected_digests[aname] = ("sha256", asset.sha256)
    return None


def verify_pinned_cache(tools_dir: pathlib.Path = TOOLS_DIR) -> list[str]:
    """Hash-verify every pinned tool asset found under ``tools/``.

    P-39: an exact-hit tools cache used to skip the download step
    entirely, so pinned bytes were never re-verified and a poisoned
    or stale cache entry persisted until the key changed.  This
    runs on every restore (exact or partial): any file whose name
    matches a pinned asset must match the pinned digest and size,
    and a mismatch deletes the file and reports an error so the
    caller fails instead of executing unverified bytes.  Files
    that are not pinned assets (patch bundles verified at download
    time, patches-list.json, Play clients) are left alone.
    """
    from src import tool_manifest

    pins = tool_manifest.load_manifest()
    by_asset_name: dict[str, list] = {}
    for pin in pins.values():
        for asset in pin.assets.values():
            by_asset_name.setdefault(asset.name, []).append((pin, asset))
    errors: list[str] = []
    if not tools_dir.is_dir():
        return errors
    for path in sorted(tools_dir.rglob("*")):
        if not path.is_file() or path.name not in by_asset_name:
            continue
        candidates = by_asset_name[path.name]
        if any(
            verify_asset_checksum(path, ("sha256", asset.sha256))
            and (asset.size is None or path.stat().st_size == asset.size)
            for _pin, asset in candidates
        ):
            continue
        errors.append(
            f"pinned tool asset {path} does not match tools-manifest.json; "
            "deleting the unverified cache entry"
        )
        path.unlink(missing_ok=True)
    return errors


def _is_cacheable_tool_filename(name: str) -> bool:
    """Mirror src.patch_bundle_cache.is_cacheable_tool_file.

    Kept local so this script's transport helpers stay importable
    without the src package (see main()).
    """
    norm = name.casefold()
    if norm.endswith((".mpp", ".rvp", ".reseam")) or norm in (
        "patches-list.json", "patches.json"
    ) or norm.startswith("reseam-"):
        return True
    return norm.endswith(".jar") and not (
        "sources" in norm or "javadoc" in norm
    )


def prune_stale_tool_files(
    dest_dir: pathlib.Path, wanted_names: set[str]
) -> list[str]:
    """Delete cacheable tool files that are not in the current set.

    The tools directory is restored from the Actions cache, so every
    historical CLI jar / patch bundle a source ever used accumulates
    there, is re-uploaded into the draft bundle cache under each new
    tag, and is listed in that tag's integrity manifest — measured
    2026-12-25: 493 draft assets / 11.37 GB for 44 sources whose
    current set is ~135 assets / 2.53 GB.  Downstream selection only
    ever picks the newest bundle and one CLI jar, so the historical
    files are dead weight (and an arbitrary-order CLI pick hazard).

    Only cacheable tool files are touched, and only when the wanted
    set is non-empty and contains a patch bundle, so a partial or
    mis-resolved download can never empty a source directory.
    Returns the removed filenames.
    """
    if not wanted_names or not any(
        name.casefold().endswith((".mpp", ".rvp", ".reseam"))
        or (name.casefold().endswith(".jar") and "patch" in name.casefold())
        for name in wanted_names
    ):
        return []
    removed: list[str] = []
    for path in sorted(dest_dir.iterdir()):
        if (
            path.is_file()
            and path.name not in wanted_names
            and _is_cacheable_tool_filename(path.name)
        ):
            path.unlink()
            removed.append(path.name)
    if removed:
        logging.info(
            f"  🧹 Pruned {len(removed)} stale tool file(s) from "
            f"{dest_dir}: {', '.join(removed)}"
        )
    return removed


def _is_permanent_github_error(message: str) -> bool:
    """Return whether retrying the same GitHub credential cannot help."""
    normalized = message.lower()
    return any(
        marker in normalized
        for marker in (
            "401 unauthorized",
            "bad credentials",
            "http 401",
            "resource not accessible by integration",
            "404 not found",
            "http 404",
            "release not found",
        )
    )


def _same_repository(first: str, second: str) -> bool:
    """Compare GitHub owner/repository slugs without case sensitivity."""
    return bool(first.strip()) and first.strip().casefold() == second.strip().casefold()


def _credential_candidates(primary_token: str, fallback_token: str) -> list[tuple[str, str]]:
    candidates: list[tuple[str, str]] = []
    seen: set[str] = set()
    for label, token in (("PAT", primary_token), ("GITHUB_TOKEN", fallback_token)):
        token = token.strip()
        if token and token not in seen:
            candidates.append((label, token))
            seen.add(token)
    return candidates


def download_asset_gh(
    repo: str,
    tag: str,
    filename: str,
    dest: pathlib.Path,
    token: str,
    fallback_token: str = "",
    retries: int = 3,
) -> bool:
    """Download a private release asset atomically with actionable auth failures."""
    credentials = _credential_candidates(token, fallback_token)
    if not credentials:
        logging.error(
            "  ❌ No GitHub credential is configured. Set the repository Actions "
            "secret PAT to a token that can read the private repository."
        )
        return False

    dest.parent.mkdir(parents=True, exist_ok=True)
    for credential_label, credential in credentials:
        for attempt in range(1, retries + 1):
            try:
                env = {**os.environ, "GH_TOKEN": credential}
                verify_cmd = [
                    "gh",
                    "release",
                    "view",
                    tag,
                    "--repo",
                    repo,
                    "--json",
                    "assets",
                    "--jq",
                    ".assets[].name",
                ]
                verify_result = subprocess.run(
                    verify_cmd, capture_output=True, text=True, env=env
                )
                verify_detail = "\n".join(
                    part.strip()
                    for part in (verify_result.stderr, verify_result.stdout)
                    if part.strip()
                )
                if verify_result.returncode != 0:
                    if _is_permanent_github_error(verify_detail):
                        logging.error(
                            f"  ❌ {credential_label} cannot access "
                            f"{repo}@{tag}: {verify_detail or 'access denied'}"
                        )
                        if credential_label == "PAT":
                            logging.error(
                                "     Fine-grained PAT requirements: resource "
                                f"owner '{repo.split('/', 1)[0]}', selected "
                                f"repository '{repo}', Contents: Read-only."
                            )
                        break
                    logging.warning(
                        f"  ⚠️  {credential_label} preflight attempt {attempt}: "
                        f"gh exit={verify_result.returncode}"
                        + (f" stderr={verify_detail}" if verify_detail else "")
                    )
                    if attempt < retries:
                        time.sleep(10 * attempt)
                    continue

                available_assets = {
                    name.strip()
                    for name in verify_result.stdout.splitlines()
                    if name.strip()
                }
                if filename not in available_assets:
                    available = ", ".join(sorted(available_assets)) or "(none)"
                    logging.error(
                        f"  ❌ Release {repo}@{tag} is accessible, but asset "
                        f"'{filename}' does not exist. Available assets: {available}"
                    )
                    return False

                with tempfile.TemporaryDirectory(
                    prefix=f".{dest.name}.", dir=dest.parent
                ) as temp_dir:
                    cmd = [
                        "gh", "release", "download", tag,
                        "--repo", repo,
                        "--pattern", filename,
                        "--dir", temp_dir,
                        "--clobber",
                    ]
                    result = subprocess.run(
                        cmd, capture_output=True, text=True, env=env
                    )
                    downloaded = pathlib.Path(temp_dir) / filename
                    if (
                        result.returncode == 0
                        and downloaded.exists()
                        and downloaded.stat().st_size > 0
                    ):
                        downloaded.replace(dest)
                        logging.info(
                            f"  ✅ {dest.name} ({dest.stat().st_size:,} bytes)"
                        )
                        return True

                    detail = "\n".join(
                        part.strip()
                        for part in (result.stderr, result.stdout)
                        if part.strip()
                    )
                    if _is_permanent_github_error(detail):
                        logging.error(
                            f"  ❌ {credential_label} was rejected for {repo}; "
                            "this authentication/access/not-found error will "
                            "not succeed by retrying the same credential."
                        )
                        break
                    logging.warning(
                        f"  ⚠️  {credential_label} attempt {attempt}: "
                        f"gh exit={result.returncode}"
                        + (f" stderr={detail}" if detail else "")
                    )
            except Exception as e:
                logging.warning(
                    f"  ⚠️  {credential_label} attempt {attempt}: {e}"
                )
            if attempt < retries:
                time.sleep(10 * attempt)

    logging.error(
        f"  ❌ Could not download {repo}@{tag}/{filename}. Verify the release "
        "tag and asset name; for a 401 Bad credentials response, rotate the "
        "Actions secret PAT and grant it read access to this private repository."
    )
    return False

def cached_bundle_tags_from_env() -> tuple[dict[str, str], bool]:
    """``(cached tags by source, listing known)`` from the pre-job.

    The patch-bundle cache is a draft release, invisible to a
    contents:read token (provider-health).  A contents:write
    pre-job lists the cached tags and hands them over as
    ``CACHED_BUNDLE_TAGS_JSON`` / ``CACHED_BUNDLE_TAGS_KNOWN`` --
    the same contract check-upstream already uses.  ``known`` is
    False when the listing itself could not be made: an empty map
    then means "unknown", never "no cached bundle exists".
    """
    raw = os.environ.get("CACHED_BUNDLE_TAGS_JSON", "").strip()
    if not raw:
        return {}, False
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as error:
        raise ValueError(
            "CACHED_BUNDLE_TAGS_JSON must be valid JSON"
        ) from error
    if not isinstance(parsed, dict):
        raise ValueError("CACHED_BUNDLE_TAGS_JSON must be a JSON object")
    tags = {
        str(name): str(tag).strip()
        for name, tag in parsed.items()
        if str(tag).strip()
    }
    known = (
        os.environ.get("CACHED_BUNDLE_TAGS_KNOWN", "").strip().lower()
        == "true"
    )
    return tags, known


def main(argv: list[str] | None = None) -> int:
    # argv=None means "no arguments" for in-process callers/tests;
    # the CLI entry point passes sys.argv[1:] explicitly.
    args = list(argv or [])
    if args == ["--verify-pinned-cache"]:
        errors = verify_pinned_cache()
        for error in errors:
            logging.error(f"  ❌ {error}")
        if errors:
            return 1
        logging.info("  🔒 pinned tool cache verified against tools-manifest.json")
        return 0
    if args:
        logging.error(f"unknown arguments: {args}")
        return 2
    # Import only for the full download command. Keeping the transport helpers
    # dependency-free makes authentication/error handling independently testable.
    from src import utils

    failed_sources: dict[str, dict] = {}
    succeeded_sources: dict[str, str] = {}
    # W2-44: every source names the same CLI repo pinned to the same
    # tag, so release metadata and the identical ~48.8 MB CLI jar were
    # fetched 43x per run.  Cache release metadata per (repo, tag)
    # and share verified asset downloads across sources within a run.
    release_cache: dict[tuple, dict] = {}
    shared_assets: dict[str, pathlib.Path] = {}
    try:
        source_tags = json.loads(os.environ.get("SOURCE_TAGS_JSON", "{}"))
    except json.JSONDecodeError as error:
        raise ValueError("SOURCE_TAGS_JSON must be valid JSON") from error
    if not isinstance(source_tags, dict):
        raise ValueError("SOURCE_TAGS_JSON must be a JSON object")
    cached_bundle_tags, cached_listing_known = cached_bundle_tags_from_env()

    for source_path in sorted(SOURCES_DIR.glob("*.json")):
        source_name = source_path.stem
        if source_name == "github":
            continue  # github.json uses the same files as morphe

        with source_path.open(encoding="utf-8") as source_file:
            repos_info = json.load(source_file)

        if isinstance(repos_info, dict):
            continue  # skip the bundle format

        name = repos_info[0]["name"]
        if source_tags and name not in source_tags:
            logging.warning(
                f"⏭️  Skipping source '{name}': excluded from resolved source tags"
            )
            continue

        dest_dir = TOOLS_DIR / name
        dest_dir.mkdir(parents=True, exist_ok=True)

        logging.info(f"\n📦 Downloading tools for source: {name}")

        # If a SOURCE_TAG_<SOURCE_NAME> environment variable is passed,
        # prefer that tag
        env_tag_key = f"SOURCE_TAG_{source_name.upper().replace('-', '_')}"
        env_tag = str(source_tags.get(name) or os.environ.get(env_tag_key, "")).strip()
        logging.info(
            f"  SOURCE_TAG env ({env_tag_key}): "
            f"{env_tag or '(not set, will use sources json)'}"
        )

        source_failed = False
        source_failure_reasons = []
        resolved_patch_release: tuple[str, str, str] | None = None
        # Filenames the current releases actually want in dest_dir.
        # On success the directory is pruned to exactly this set so
        # historical jars/bundles restored from the Actions tools
        # cache do not accumulate (see prune_stale_tool_files).  A
        # draft-cache restore fallback leaves the wanted set unknown
        # for that repo, so pruning is disabled for the source then:
        # the restored bundle is the fallback and must stay intact.
        wanted_filenames: set[str] = set()
        restored_from_cache = False
        # Set when the upstream is unreachable and the draft cache
        # cannot be restored from this job, but the pre-job listing
        # proves a cached bundle exists: the source continues on
        # the cached tag (provider-health semantics) and the
        # patches-list fetch from the dead upstream is skipped --
        # the cached bundle already carries it.
        cached_tag_continued = False
        for repo_idx, repo_info in enumerate(repos_info[1:]):
            user = repo_info["user"]
            repo = repo_info["repo"]
            # The first repository is the CLI; the rest are patch bundles.
            is_cli_repo = repo_idx == 0
            tag = (
                repo_info["tag"]
                if is_cli_repo
                else (env_tag if env_tag else repo_info["tag"])
            )
            if is_cli_repo:
                # tools-manifest.json pins this CLI to an exact tag;
                # the configured selector ("latest") must not float
                # past it (audit M-14/M-16).
                from src import tool_manifest

                cli_pin = tool_manifest.tool_for_repo(user, repo)
                if cli_pin is not None:
                    if tag != cli_pin.version:
                        logging.info(
                            f"  📌 {user}/{repo}: tools manifest pins CLI "
                            f"to {cli_pin.version} (configured: {tag})"
                        )
                    tag = cli_pin.version

            include_prereleases = repo_info.get(
                "include_prereleases", not is_cli_repo
            )
            release_key = (
                user,
                repo,
                tag,
                bool(repo_info.get("gitlab")),
                bool(repo_info.get("codeberg")),
                include_prereleases,
            )
            try:
                if release_key in release_cache:
                    release = release_cache[release_key]
                elif repo_info.get("codeberg"):
                    release = utils.detect_codeberg_release(user, repo, tag)
                    release_cache[release_key] = release
                elif repo_info.get("gitlab"):
                    release = utils.detect_gitlab_release(user, repo, tag)
                    release_cache[release_key] = release
                else:
                    # CLI: GitHub's "releases/latest" (stable only, as the Morphe
                    # documentation directs).  Patch bundles keep following the
                    # newest upstream release, pre-releases included, unless
                    # the source opts out (include_prereleases: false) because
                    # its pre-releases target a different package.
                    release = utils.detect_github_release(
                        user,
                        repo,
                        tag,
                        include_prereleases=include_prereleases,
                    )
                    release_cache[release_key] = release
            except Exception as e:
                logging.warning(
                    f"  ⚠️  Could not fetch release for {user}/{repo}: {e}; "
                    "checking draft release cache"
                )
                from src import patch_bundle_cache
                restored = patch_bundle_cache.restore_cached_bundle(name, dest_dir)
                if restored:
                    restored_from_cache = True
                    logging.info(f"  ✅ Restored from draft release cache for {name}: {restored}")
                    matched_any = True
                    if not is_cli_repo:
                        # M-13: the restored bundle's tag is whatever
                        # the cache actually holds, which may be older
                        # than the requested selector.  Record the
                        # *actual* tag — recording the request here
                        # previously wrote an unrequested tag into
                        # source_tags as if it were the truth.
                        actual_tag = (
                            patch_bundle_cache.get_cached_bundle_tags().get(
                                name, ""
                            )
                        )
                        if (
                            env_tag
                            and env_tag != "latest"
                            and actual_tag
                            and actual_tag != env_tag
                        ):
                            logging.error(
                                f"  ❌ Cached bundle for {name} is "
                                f"{actual_tag}, not the requested "
                                f"{env_tag}; refusing to record the "
                                "request as the resolved tag"
                            )
                            source_failed = True
                            source_failure_reasons.append(
                                f"{user}/{repo}: cached tag {actual_tag} "
                                f"!= requested {env_tag}"
                            )
                            break
                        if not actual_tag:
                            logging.warning(
                                f"  ⚠️  Could not determine the restored "
                                f"bundle's tag for {name}; recording "
                                f"requested selector {tag}"
                            )
                        resolved_patch_release = (
                            user,
                            repo,
                            actual_tag or tag,
                        )
                    continue
                # Provider-health: this job's token cannot see the
                # draft cache, so a restore failure proves nothing.
                # When the contents:write pre-job listing is known
                # and holds a cached bundle for this source, the
                # source is healthy on the cached tag -- the build
                # job (contents:write) restores it for real.  An
                # unknown listing, or a known listing with no cache
                # for the source, stays fail-closed.
                cached_tag = (
                    cached_bundle_tags.get(name, "")
                    if cached_listing_known and not is_cli_repo
                    else ""
                )
                if (
                    cached_tag
                    and cached_tag.casefold() not in {"latest", "unknown"}
                    and (
                        not env_tag
                        or env_tag == "latest"
                        or cached_tag == env_tag
                    )
                ):
                    logging.warning(
                        f"  ⚠️  Upstream {user}/{repo} unreachable "
                        f"({e}) and the draft cache is not visible "
                        f"from this job, but the cached-bundle "
                        f"listing proves bundle {cached_tag} is "
                        f"cached for {name}; continuing on the "
                        "cached tag"
                    )
                    restored_from_cache = True
                    cached_tag_continued = True
                    matched_any = True
                    resolved_patch_release = (user, repo, cached_tag)
                    continue
                logging.error(f"  ❌ Could not fetch release for {user}/{repo}: {e}")
                source_failed = True
                source_failure_reasons.append(f"{user}/{repo}: {e}")
                break

            if not is_cli_repo:
                resolved_tag = str(release.get("tag_name") or "").strip()
                if not resolved_tag:
                    logging.error(
                        f"  ❌ Patch release for {user}/{repo}@{tag} did not "
                        "provide its resolved tag; refusing unpinned metadata"
                    )
                    source_failed = True
                    source_failure_reasons.append(f"{user}/{repo}: unresolved patch release tag")
                    break
                else:
                    resolved_patch_release = (user, repo, resolved_tag)

            all_assets = release.get("assets", [])

            wanted_assets: list[dict] = []
            for asset in all_assets:
                aname = asset["name"]
                if aname.endswith((".asc", ".sig", ".sha256", ".sha512", ".md5")):
                    continue

                if is_cli_repo:
                    is_wanted = (
                        aname == "reseam-linux-x64"
                        or (aname.endswith(".jar") and not (
                            "sources" in aname.lower()
                            or "javadoc" in aname.lower()
                        ))
                    )
                else:
                    is_wanted = aname.endswith(
                        (".mpp", ".rvp", ".reseam")
                    ) or aname == "patches.json" or (
                        aname.endswith(".jar") and "patch" in aname.lower()
                    )
                if is_wanted:
                    wanted_assets.append(asset)

            wanted_filenames.update(
                str(asset["name"]) for asset in wanted_assets
            )

            # Integrity: when the release publishes a checksum for an asset
            # (sidecar file, aggregate checksum file, or the GitHub API
            # digest), the downloaded bytes must match it.  Assets with
            # no verified digest at all are refused for CLI and patch
            # repos alike (HQ-H-20; W1-20 below).
            expected_digests = expected_asset_digests(
                all_assets,
                [str(asset["name"]) for asset in wanted_assets],
                dest_dir,
            )
            # Apply any in-repo manifest pin covering this repo.  For
            # the CLI repo this is the original W1-19 behaviour; audit
            # M4 extends it to patch sources: GitLab publishes no asset
            # digests at all, so the one GitLab patch source (paresh)
            # is pinned in tools-manifest.json like a tool.  Codeberg
            # likewise publishes no API asset digest, so a Codeberg
            # patch source needs the same manifest pin.  An
            # upstream release changes the asset name, which is not in
            # the pin, so the source fails closed until the pin is
            # bumped — it can no longer fail on EVERY run just for
            # being hosted on GitLab, and it can never slip through
            # unverified either.
            manifest_error = apply_tool_manifest(
                expected_digests,
                [str(asset["name"]) for asset in wanted_assets],
                user,
                repo,
            )
            if manifest_error:
                logging.error(f"  ❌ {manifest_error}")
                source_failed = True
                source_failure_reasons.append(manifest_error)
                break

            if not is_cli_repo:
                # Patch bundles are executable code: refuse any asset
                # the release does not publish a strong digest for,
                # instead of using it with a warning (W1-20/C5-12).
                unverified = unverified_patch_assets(
                    [str(asset["name"]) for asset in wanted_assets],
                    expected_digests,
                )
                if unverified:
                    logging.error(
                        f"  ❌ Patch asset(s) {unverified} for "
                        f"{user}/{repo}@{tag} publish no sha256/sha512 "
                        "digest; refusing unverified patch bundle(s)"
                    )
                    source_failed = True
                    source_failure_reasons.append(
                        "no strong digest published for patch asset(s): "
                        + ", ".join(unverified)
                    )
                    break

            matched_any = False
            for asset in wanted_assets:
                aname = asset["name"]
                matched_any = True
                dest_file = dest_dir / aname
                expected = expected_digests.get(aname)
                if dest_file.exists() and dest_file.stat().st_size > 0:
                    if expected is None:
                        # HQ-H-20: an existing file with no verified
                        # digest is not warn-and-accept; refuse it.
                        logging.error(
                            f"  ❌ no verified digest for {aname}; "
                            "refusing unverified tool asset"
                        )
                        dest_file.unlink(missing_ok=True)
                        source_failed = True
                        source_failure_reasons.append(
                            f"no verified digest for asset {aname}"
                        )
                        break
                    if verify_asset_checksum(dest_file, expected):
                        logging.info(
                            f"  ⏭️  already exists and checksum verified: {aname}"
                        )
                        continue
                    logging.warning(
                        f"  ⚠️  existing {aname} failed checksum verification; "
                        "downloading it again"
                    )
                    dest_file.unlink(missing_ok=True)

                # W2-44: an identical asset (same download URL) that
                # was already fetched and verified earlier in this
                # run is reused instead of downloaded again.  The
                # reuse is a hardlink when possible so the tools
                # cache also stores the shared bytes only once; the
                # destination still passes the checksum verification
                # below before it is registered as shared.
                download_url = str(asset["browser_download_url"])
                shared_from = shared_assets.get(download_url)
                if (
                    shared_from is not None
                    and shared_from.is_file()
                    and expected is not None
                    and verify_asset_checksum(shared_from, expected)
                ):
                    try:
                        os.link(shared_from, dest_file)
                    except OSError:
                        shutil.copy2(shared_from, dest_file)
                    logging.info(
                        f"  ♻️  {aname}: reusing identical asset already "
                        f"downloaded this run ({shared_from})"
                    )
                else:
                    logging.info(f"  ⬇️  {aname}")
                    if not download_asset(download_url, dest_file):
                        source_failed = True
                        source_failure_reasons.append(f"failed to download asset {aname}")
                        break

                if expected is None:
                    # HQ-H-20: no digest (manifest pin or strong
                    # published digest) means refusal, not a warning.
                    logging.error(
                        f"  ❌ no checksum published for {aname}; "
                        "refusing unverified tool asset"
                    )
                    dest_file.unlink(missing_ok=True)
                    source_failed = True
                    source_failure_reasons.append(
                        f"no verified digest for asset {aname}"
                    )
                    break
                elif verify_asset_checksum(dest_file, expected):
                    logging.info(
                        f"  🔒 {aname} checksum verified ({expected[0]})"
                    )
                    shared_assets.setdefault(download_url, dest_file)
                else:
                    # One corrupted transfer must not exclude a whole
                    # source: download the asset once more and re-verify.
                    # Only a repeated mismatch is treated as a real one.
                    logging.warning(
                        f"  ⚠️  {aname} failed checksum verification; "
                        "downloading it once more before deciding"
                    )
                    dest_file.unlink(missing_ok=True)
                    if not download_asset(
                        asset["browser_download_url"], dest_file
                    ):
                        source_failed = True
                        source_failure_reasons.append(
                            f"failed to download asset {aname}"
                        )
                        break
                    if verify_asset_checksum(dest_file, expected):
                        logging.info(
                            f"  🔒 {aname} checksum verified "
                            f"({expected[0]}) after re-download"
                        )
                        shared_assets.setdefault(download_url, dest_file)
                        continue
                    dest_file.unlink(missing_ok=True)
                    logging.error(
                        f"  ❌ checksum mismatch for {aname}: the downloaded "
                        "file does not match the digest published with the "
                        "release; refusing to use it"
                    )
                    source_failed = True
                    source_failure_reasons.append(
                        f"checksum mismatch for asset {aname}"
                    )
                    break

            if source_failed:
                break

            if not matched_any:
                role = "CLI" if is_cli_repo else "patches"
                available = [a["name"] for a in all_assets] or [
                    "(no assets in release)"
                ]
                logging.error(
                    f"  ❌ No {role} asset matched for {user}/{repo}@{tag}. "
                    f"Available assets: {available}"
                )
                source_failed = True
                source_failure_reasons.append(
                    f"no {role} asset found in {user}/{repo}@{tag}"
                )
                break

        if not source_failed:
            patches_list_file = (
                None if cached_tag_continued else PATCHES_LIST_FILES.get(name)
            )
            if patches_list_file:
                if resolved_patch_release is None:
                    logging.error(
                        "  ❌ Cannot download patches-list.json without the resolved "
                        "patch bundle release tag"
                    )
                    source_failed = True
                    source_failure_reasons.append("patches-list.json release tag")
                else:
                    patch_user, patch_repo, patch_tag = resolved_patch_release
                    patches_list_url = tagged_patches_list_url(
                        patch_user,
                        patch_repo,
                        patch_tag,
                        patches_list_file,
                    )
                    dest_file = dest_dir / "patches-list.json"
                    # P-39: never reuse an existing patches-list.json
                    # unverified -- a partial cache restore can carry
                    # one from a different bundle tag, and patch
                    # selection would silently follow the stale list.
                    # Always fetch fresh from the resolved tag and
                    # require it to parse as JSON.
                    logging.info(
                        f"  ⬇️  patches-list.json (from {patch_user}/{patch_repo}@{patch_tag})"
                    )
                    if not download_asset(patches_list_url, dest_file):
                        source_failed = True
                        source_failure_reasons.append("failed to download patches-list.json")
                    else:
                        wanted_filenames.add("patches-list.json")
                        try:
                            json.loads(dest_file.read_text(encoding="utf-8"))
                        except (OSError, json.JSONDecodeError) as error:
                            logging.error(
                                f"  ❌ patches-list.json from {patch_tag} "
                                f"is not valid JSON: {error}"
                            )
                            dest_file.unlink(missing_ok=True)
                            source_failed = True
                            source_failure_reasons.append(
                                "patches-list.json is not valid JSON"
                            )

        if not source_failed and any(
            f.suffix == ".reseam" for f in dest_dir.iterdir() if f.is_file()
        ):
            # Reseam source: patches.json is the release index.
            # Validate it fail-closed (pinned signer, https .reseam,
            # latest stable == resolved tag) and convert it to the
            # patches-list.json shape selection/versioning consume.
            try:
                from src import reseam_index

                index = reseam_index.parse_index(
                    json.loads(
                        (dest_dir / "patches.json").read_text(
                            encoding="utf-8"
                        )
                    ),
                    expected_public_key=(
                        reseam_index.ANDDEA_BUNDLE_PUBLIC_KEY
                    ),
                )
                release = reseam_index.latest_stable_release(index)
                resolved_tag = (
                    resolved_patch_release[2]
                    if resolved_patch_release is not None else ""
                )
                if resolved_tag.lstrip("v") != str(
                    release.get("version") or ""
                ).lstrip("v"):
                    raise reseam_index.ReseamIndexError(
                        f"patches.json latest stable "
                        f"{release.get('version')!r} != resolved tag "
                        f"{resolved_tag!r}"
                    )
                (dest_dir / "patches-list.json").write_text(
                    json.dumps(
                        reseam_index.to_patches_list(index, release)
                    ),
                    encoding="utf-8",
                )
                wanted_filenames.update(
                    {"patches.json", "patches-list.json"}
                )
                cli_file = dest_dir / "reseam-linux-x64"
                if cli_file.is_file():
                    cli_file.chmod(0o755)
                    wanted_filenames.add("reseam-linux-x64")
                logging.info(
                    "  🔒 Reseam index verified: %s, %d patches",
                    release.get("version"),
                    len(release.get("patches") or []),
                )
            except Exception as error:
                logging.error(f"  ❌ Reseam index rejected: {error}")
                source_failed = True
                source_failure_reasons.append(
                    f"Reseam index rejected: {error}"
                )

        if source_failed:
            logging.warning(f"❌ Source '{name}' tools download failed. Excluding from active build.")
            failed_sources[name] = {
                "source": name,
                "reasons": source_failure_reasons,
            }
            # Clean up incomplete directory
            shutil.rmtree(dest_dir, ignore_errors=True)
        else:
            if not restored_from_cache:
                prune_stale_tool_files(dest_dir, wanted_filenames)
            # Record the tag that was actually resolved for the patch
            # repo, not the requested selector (M-13).
            succeeded_sources[name] = (
                resolved_patch_release[2]
                if resolved_patch_release is not None
                else (env_tag or tag)
            )

    # Record failure and status metadata for automatic issue reporting
    metadata_dir = pathlib.Path("build-metadata")
    metadata_dir.mkdir(parents=True, exist_ok=True)
    failures_file = metadata_dir / "tool-download-failures.json"
    all_failed_sources = {}
    if failures_file.is_file():
        try:
            all_failed_sources = json.loads(failures_file.read_text(encoding="utf-8"))
        except Exception:
            all_failed_sources = {}
    all_failed_sources.update(failed_sources)
    failures_file.write_text(json.dumps(all_failed_sources, indent=2), encoding="utf-8")

    status_file = metadata_dir / "tool-download-status.json"
    status_file.write_text(
        json.dumps({
            "succeeded": succeeded_sources,
            "failed": all_failed_sources,
        }, indent=2),
        encoding="utf-8",
    )

    # Update GITHUB_OUTPUT with succeeded sources so subsequent steps use only working sources
    output = os.getenv("GITHUB_OUTPUT")
    if output:
        with pathlib.Path(output).open("a", encoding="utf-8") as handle:
            handle.write(f"resolved_tags={json.dumps(succeeded_sources, separators=(',', ':'))}\n")

    if failed_sources:
        logging.warning(f"\n⚠️  {len(failed_sources)} source(s) failed and were excluded:")
        for fname, finfo in failed_sources.items():
            logging.warning(f"  - {fname}: {'; '.join(finfo['reasons'])}")

    if failed_sources and not succeeded_sources:
        logging.error("\n❌ All attempted sources failed to download build tools.")
        return 1

    if succeeded_sources:
        logging.info(f"\n✅ {len(succeeded_sources)} source(s) downloaded successfully.")
    else:
        logging.info("\n⏭️  No sources required tool downloads.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
