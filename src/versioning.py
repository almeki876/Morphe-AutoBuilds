"""Version identities shared by patch CLIs and APK providers.

Patch tools and APK sites do not use one universal version identifier. A
single Android release may be shown as a human-readable version name
(``8.8.6``), a version code (``88600``), or a vendor suffix
(``1.21.0-release``). Keeping both name and code prevents provider-specific
configuration from pinning the build to stale identifiers.
"""

from __future__ import annotations

from dataclasses import dataclass
import re


_PATCH_COUNT_RE = re.compile(r"\s+\(\d+\s+patch(?:es)?\)\s*$", re.IGNORECASE)
_VERSION_CODES_METADATA_RE = re.compile(
    r"\s+\[versionCodes:\s*(?P<codes>[^\]]+)\]\s*$", re.IGNORECASE
)
_VERSION_CODE_ENTRY_RE = re.compile(r"\b[A-Za-z0-9_]+=(\d+)\b")


def cli_version_codes(raw: str | None) -> tuple[str, ...]:
    """Distinct versionCodes a patch CLI ``[versionCodes: ...]`` table asserts.

    The table is the patch bundle's compatibility constraint, not
    display metadata: the CLI filters patches by versionCode, so a
    same-name sibling build outside this set (windy 51.5.0 code
    5105001 vs the compatible 5105000) gets every patch skipped as
    incompatible.  Callers must not let provider metadata substitute
    a code outside the asserted set.
    """
    if not raw:
        return ()
    match = re.search(r"\[versionCodes:\s*([^\]]+)\]", raw, re.IGNORECASE)
    if not match:
        return ()
    codes: list[str] = []
    for code in _VERSION_CODE_ENTRY_RE.findall(match.group(1)):
        if code not in codes:
            codes.append(code)
    return tuple(codes)
_CODE_AND_NAME_RE = re.compile(
    # The name may start with a letter: non-digit versionNames are
    # general (Poweramp ``1031004 (build-1031-bundle-play)`` is the
    # recorded describe() form).  Requiring a digit made that form
    # fail to round-trip -- the whole string became the name with
    # code=None, its order key folded in both numbers, and a newer
    # build read as a downgrade (2026-12-29 #1784/#1787).
    r"^(?P<code>\d+)\s+\((?P<name>[A-Za-z0-9][^()]*)\)(?:\s+.*)?$"
)
_NAME_AND_CODE_RE = re.compile(
    r"^(?P<name>\d[\w.+ -]*?)\((?P<code>\d+)\)\s*$"
)
_BUILD_VERSION_RE = re.compile(r"^(?:v\d+-)?build-\d+(?:[-\w.]*)$", re.IGNORECASE)
_BUILD_CODE_SUFFIX_RE = re.compile(r"\s+build\s+(\d+)$", re.IGNORECASE)
_COMPOSITE_NAME_CODE_RE = re.compile(r"^(?P<name>.+)\.(?P<code>\d+)$")
_NUMERIC_DOTTED_VERSION_RE = re.compile(r"^\d+(?:\.\d+)+$")
_RELEASE_SUFFIX_RE = re.compile(
    r"-release(?:-(?:arm64-v8a|armeabi-v7a|armeabi|x86_64|x86))?$",
    re.IGNORECASE,
)
_DISCOVERED_VERSION_CODES: dict[tuple[str, str], str] = {}
_UNRESTRICTED_POLICIES = frozenset({"any", "null"})
_LIST_VERSIONS_HEADINGS = frozenset({"most common compatible versions:"})
# PatchLoader universal-patch warning block (any bundle): a JVM
# timestamp line, the WARNING line, a bundle descriptor
# "<Name> Patches <version> (<path>.mpp)", and one
# '- "<patch>" declared at ...' line per universal patch.  These are
# loader diagnostics, never version policy; hardcoding one bundle's
# name (shuhaibnc) left every other bundle's Any policy unreadable
# (morning-entree gboard, degraded issue since 2026-12-16).
_BUNDLE_DESCRIPTOR_RE = re.compile(
    r"^.+ patches [0-9][^ ]* \(.*\.(?:mpp|rvp)\)$", re.IGNORECASE)
_UNIVERSAL_WARNING_RE = re.compile(
    r"^(?:[a-z]{3} \d{1,2}, \d{4} .*checkuniversalpatchdefaults"
    r"|- \".+\" declared at .*)$", re.IGNORECASE)
_LOG_PREFIXES = ("info:", "warning:", "error:", "usage:")


_PRERELEASE_TOKEN_RE = re.compile(
    # Consume the optional separator before the prerelease number
    # (``-dev.10``, ``-rc.2``) as part of the token: leaving ``.10``
    # behind made it an extra version component, so ``v1.1.0-dev.2``
    # ordered *above* the ``v1.1.0`` stable release and stable
    # releases after a dev line were never detected (2026-12-25).
    r"[-+_.](alpha|beta|preview|pre|rc|dev)(?:[._]?(\d+))?(?![a-z])",
    re.IGNORECASE,
)
_PRERELEASE_RANK = {"dev": 0, "alpha": 1, "beta": 2, "preview": 2, "pre": 2, "rc": 3}
_ARCH_SUFFIX_RE = re.compile(
    r"[-_](?:arm64-v8a|armeabi-v7a|armeabi|x86_64|x86)$", re.IGNORECASE
)


def version_name_order_key(name: str) -> tuple | None:
    """Order key for a version *name* alone, or ``None`` if unorderable.

    PDCA P-35/P-37: update detection used to treat any name change as
    an update when versionCodes were not both known, so a mirror
    rollback (``2.0`` -> ``1.0``, ``build-1031-...`` ->
    ``build-1025-...``) dispatched a build of the older base, while
    equivalent spellings (``4.14`` -> ``4.14.0``,
    ``1.21.0-release`` -> ``1.21.0``) false-fired as updates.  This
    key makes those comparisons explicit:

    - ``+...`` build metadata is not a version component and its
      digits are dropped, but a prerelease token after ``+`` still
      ranks below the plain release (``26.22.0+rc3-2026.12.02`` <
      ``26.22.0``): vendors ship rc builds in that spelling, and the
      cache/state order keys already treated it as a prerelease, so
      detection ordering the other way could rewind state
      (2026-12-25 reinspection D-04).  This is the one canonical
      ordering; cache_policy / patch_bundle_cache /
      save_successful_state mirror it and a cross-system test pins
      sign agreement on shared vectors.
    - A separator-delimited prerelease token ranks below the plain
      release of the same components (``1.2.3-rc1`` < ``1.2.3``).
    - ``-release`` / architecture suffixes and trailing zero
      components are spelling, not order (``4.14`` == ``4.14.0``).
    - A leading ``v`` (release tags) is spelling (``v2.0.0`` ==
      ``2.0.0``), so the same key orders upstream tags (P-37).

    Names with no numeric component at all return ``None``: callers
    must not claim an ordering they cannot prove.
    """
    text = str(name).strip()
    if not text:
        return None
    # A prerelease token after '+' (vendor rc spelling) still ranks
    # below the plain release; other build metadata never orders.
    metadata_prerelease = None
    if "+" in text:
        metadata_prerelease = _PRERELEASE_TOKEN_RE.search(
            "+" + text.split("+", 1)[1])
    text = text.split("+", 1)[0]
    text = _RELEASE_SUFFIX_RE.sub("", text)
    text = _ARCH_SUFFIX_RE.sub("", text)
    # A trailing calendar date is build provenance, not a version
    # component (disney-plus ``26.16.0-rc2-2026.09.08`` must not
    # outrank the plain ``26.16.0`` release).
    text = re.sub(r"[-_.]\d{4}\.\d{1,2}\.\d{1,2}$", "", text)
    if len(text) > 1 and text[0] in "vV" and text[1].isdigit():
        text = text[1:]
    prerelease_rank = 9
    prerelease_number = 0
    match = _PRERELEASE_TOKEN_RE.search(text) or metadata_prerelease
    if match:
        prerelease_rank = _PRERELEASE_RANK[match.group(1).casefold()]
        prerelease_number = int(match.group(2)) if match.group(2) else 0
        if match is not metadata_prerelease:
            text = text[: match.start()] + text[match.end() :]
    components = [int(part) for part in re.findall(r"\d+", text)]
    if not components:
        return None
    while len(components) > 1 and components[-1] == 0:
        components.pop()
    return (tuple(components), prerelease_rank, prerelease_number)


def candidate_order_key(candidate: "VersionCandidate") -> tuple:
    """Deterministic sort key for version candidates (PDCA P-73).

    Candidate lists used to sort by version name alone, so same-name
    siblings with different versionCodes (and equivalent spellings)
    kept whatever order the CLI/provider happened to emit.  The name
    order decides first, the versionCode breaks same-name ties, and
    the plain spelling wins remaining ties so the result never
    depends on input order.
    """
    name_key = version_name_order_key(candidate.name) or ((0,), 0, 0)
    code = int(candidate.code) if candidate.code and candidate.code.isdigit() else -1
    return (name_key, code, -len(candidate.name), candidate.name)


def _numeric_versions_equivalent(left: str, right: str) -> bool:
    """Match dotted numeric versions that differ only by trailing zero fields."""
    if not (
        _NUMERIC_DOTTED_VERSION_RE.fullmatch(left)
        and _NUMERIC_DOTTED_VERSION_RE.fullmatch(right)
    ):
        return False

    def components(value: str) -> tuple[int, ...]:
        parts = [int(part) for part in value.split(".")]
        while len(parts) > 1 and parts[-1] == 0:
            parts.pop()
        return tuple(parts)

    return components(left) == components(right)


@dataclass(frozen=True)
class VersionCandidate:
    """One Android release as understood by both patches and APK sites."""

    name: str
    code: str | None = None
    raw: str | None = None
    # Sibling versionCodes for the same versionName that a provider
    # listed without ABI metadata to discriminate them (APKPure CMS
    # archive, threads 434.0.0.41.74: arm64/armeabi/x86_64 codes).
    # These are NOT identity claims: matches()/matches_strict() keep
    # comparing against ``code`` only. They exist so an exact-
    # versionCode route (Google Play) can try each sibling in turn,
    # validating the downloaded APK against that sibling's code and
    # the target arch before accepting it.
    alternate_codes: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        clean_name = self.name.strip()
        clean_code = self.code.strip() if self.code else None
        alternates: list[str] = []
        for value in self.alternate_codes:
            cleaned = str(value).strip()
            if not cleaned.isdigit():
                raise ValueError(f"version code must be numeric: {value!r}")
            if cleaned != clean_code and cleaned not in alternates:
                alternates.append(cleaned)
        object.__setattr__(self, "alternate_codes", tuple(alternates))
        if not clean_name:
            raise ValueError("version name must not be empty")
        if clean_code and not clean_code.isdigit():
            raise ValueError(f"version code must be numeric: {clean_code!r}")
        if not clean_code:
            # Some vendors embed the Android versionCode in the versionName
            # itself as a trailing ``build <code>`` suffix (Netflix reports
            # ``13.0.1 build 25028`` for versionCode 25028, and its manifest
            # versionName literally carries that spelling). Recover the code
            # here, at the normalization layer, so every construction path
            # (patch CLI parsing, config pins, resolver reconstruction) keeps
            # it and exact-version requests such as ``gplaydl -v`` can use it
            # instead of silently degrading to the current release. An
            # explicitly supplied code is never overwritten. A leading zero
            # marks a display build number (``build 002``), not a versionCode
            # (whose decimal form has no leading zeros), so those names are
            # left code-less, as are hyphenated labels such as Poweramp's
            # ``build-1025-bundle-play``.
            match = _BUILD_CODE_SUFFIX_RE.search(clean_name)
            if match:
                digits = match.group(1)
                if len(digits) == 1 or not digits.startswith("0"):
                    clean_code = digits
        object.__setattr__(self, "name", clean_name)
        object.__setattr__(self, "code", clean_code)

    @property
    def canonical(self) -> str:
        """Stable version value used by cache keys, provenance, and filenames."""
        return self.name

    def describe(self) -> str:
        if self.code and self.code != self.name:
            return f"{self.code} ({self.name})"
        return self.name

    def name_matches(self, name: str) -> bool:
        """Name-only comparison, for identity RESOLUTION contexts.

        Resolution exists to replace an unverified code (e.g. the
        patch CLI's raw claim) with a verified one for the same
        version name, so comparing codes there would defeat it.
        Validation of downloaded bytes must use :meth:`matches`,
        never this.
        """
        return str(name).strip() in self.aliases("")

    def matches(self, name: str, code: str | None = None) -> bool:
        """Return whether a provider result is the same release identity."""
        normalized_name = str(name).strip()
        normalized_code = str(code).strip() if code is not None else None

        # A versionCode is the APK's immutable release identifier. Some base
        # APKs extracted from split bundles omit versionName entirely. When we
        # have an exact expected versionCode (configured or learned from a
        # provider), the matching code is sufficient in that narrow case.
        if self.code is not None and not normalized_name:
            return normalized_code == self.code

        # A numeric-only candidate whose name IS its code (a resolved
        # bare-numeric CLI value, e.g. Nova's ``88600``) is ambiguous in
        # practice: some patch sources emit Android versionCode, while
        # others emit a numeric versionName (Sleep as Android's
        # ``20260616``).  When the candidate's actual code is known, the
        # code decides (audit B2-01): a differing known code must not be
        # waved through on the name alone.  Only when the actual code is
        # unknown does the exact name match carry the comparison.
        if self.code is not None and self.name == self.code:
            if normalized_code is not None:
                return normalized_code == self.code
            return normalized_name == self.name

        if normalized_name in self.aliases(""):
            if self.code is None:
                return True
            # Audit B-01/A-C1: a versionCode is the APK's immutable release
            # identifier. When both the expected code and the candidate's
            # actual code are known, the comparison is mandatory regardless
            # of how the expected candidate was produced (``raw`` patch CLI
            # output included): sibling builds that share a versionName but
            # carry different versionCodes (phone vs TV) must not pass on
            # the name alone. ``raw`` now only records provenance; it never
            # relaxes identity matching. When the actual code is unknown
            # (None) the strict comparison below fails closed.
            if normalized_code == self.code:
                return True
            # No exception (audit A-C1-R): an earlier revision let a
            # candidate parsed from a raw display string pass when its
            # code merely appeared as a dotted component of its name.
            # That exception lived in the wrong layer — it made this
            # comparison depend on provenance and let an asserted code
            # mismatch slip through whenever the string shape matched.
            # Display fragments are now neutralised at parse time (see
            # parse_candidate): a fragment that is part of the version
            # NAME never becomes an asserted code in the first place,
            # so any code present here is a real claim and a mismatch
            # (or an unknown actual code) fails closed.
            return False

        # GitHub release tags can omit a semantically empty trailing component
        # that the APK manifest includes (AdGuard v4.14 vs versionName 4.14.0).
        # Keep this limited to dotted numeric names with no expected versionCode;
        # every non-zero component and every explicitly known code remains exact.
        if self.code is None and _numeric_versions_equivalent(
            self.name, normalized_name
        ):
            return True

        # Some APK manifests duplicate the patch CLI display form in
        # versionName, e.g. Nova reports versionName ``88600 (8.8.6)`` and
        # versionCode ``88600``. Accept this only when both exact components
        # agree, rather than weakening general version-name matching.
        if self.code is not None and normalized_code == self.code:
            if normalized_name == f"{self.code} ({self.name})":
                return True

        # Some upstream asset names append versionCode to versionName, e.g.
        # ``21.0.0.40`` while AndroidManifest.xml reports versionName=21.0.0
        # and versionCode=40. Accept only when both components agree, avoiding
        # a broad prefix match that could hide a genuinely wrong APK.
        if self.code is None and normalized_code:
            composite = _COMPOSITE_NAME_CODE_RE.match(self.name)
            if composite:
                return (
                    composite.group("name") == normalized_name
                    and composite.group("code") == normalized_code
                )

        return False

    def matches_strict(self, name: str, code: str | None = None) -> bool:
        """Identity-gate comparison (HQ-H-08): name AND code must agree.

        Unlike :meth:`matches`, which serves provider-result selection
        where a code may legitimately be unknown, a build/upload gate
        must never pass a candidate on the versionName alone: when
        either side's versionCode is missing, or the codes differ, the
        candidate is NOT the gated release (sibling builds sharing a
        versionName -- phone vs TV -- carry different codes).

        The only name spellings accepted besides the exact aliases are
        the code-proving composite forms :meth:`matches` accepts (a
        manifest name that embeds the agreeing versionCode, and a
        nameless base module whose code agrees): in each, the code --
        not the name alone -- carries the identity.
        """
        if self.code is None:
            return False
        if code is None or str(code).strip() != self.code:
            return False
        normalized_name = str(name).strip()
        if not normalized_name:
            return True
        if self.name == self.code:
            # Bare-numeric candidate whose name IS its code (Nova's
            # ``88600``): the manifest versionName is a different
            # spelling (``8.8.6``), and the agreeing code -- already
            # checked above -- is the identity proof, exactly as in
            # matches().
            return True
        if normalized_name in self.aliases(""):
            return True
        if normalized_name == f"{self.code} ({self.name})":
            return True
        composite = _COMPOSITE_NAME_CODE_RE.match(self.name)
        return bool(
            composite
            and composite.group("name") == normalized_name
            and composite.group("code") == self.code
        )

    def aliases(self, provider: str) -> tuple[str, ...]:
        """Return exact-match aliases in the order preferred by a provider."""
        name = self.name
        without_release = _RELEASE_SUFFIX_RE.sub("", name)
        names = [without_release, name] if without_release != name else [name]

        if provider == "apkpure" and self.code:
            ordered = [self.code, *names]
        elif provider == "apkcombo" and self.code:
            ordered = [*names, self.code]
        elif provider == "aptoide" and self.code:
            ordered = [*names, self.code]
        else:
            ordered = names
        return tuple(dict.fromkeys(value for value in ordered if value))


class ParsedCandidates(list[VersionCandidate]):
    """Parsed releases plus whether the CLI stated an unrestricted policy.

    ``get_supported_version_candidates`` historically uses truthiness to
    distinguish malformed CLI output from a recognized result. An unrestricted
    policy (``Any``/``null``) legitimately has zero concrete candidates, so a
    plain empty list loses the information that parsing succeeded. Preserve
    list behavior for callers while making a *fully recognized* unrestricted
    result truthy; iteration and length remain empty so downstream code still
    selects the latest available APK.
    """

    def __init__(
        self,
        values: list[VersionCandidate] | None = None,
        *,
        unrestricted: bool = False,
    ) -> None:
        super().__init__(values or [])
        self.unrestricted = unrestricted

    def __bool__(self) -> bool:
        # list does not implement __bool__; sequence truthiness is based on
        # __len__. Use length explicitly while preserving the special truthy
        # state for a recognized unrestricted (Any/null) policy.
        return len(self) > 0 or self.unrestricted


def remember_version_code(package: str, version: str, code: str) -> None:
    """Keep a version code discovered while visiting another provider.

    APKMirror exposes Android versionCode in each variant row, while APKPure's
    stable old-version endpoint requires that code. Keeping it for the current
    build lets APKPure take over when APKMirror's final download is blocked.
    """
    clean_package = package.strip()
    clean_version = version.strip()
    clean_code = code.strip()
    if clean_package and clean_version and clean_code.isdigit():
        _DISCOVERED_VERSION_CODES[(clean_package, clean_version)] = clean_code


def discovered_version_code(package: str, version: str) -> str | None:
    return _DISCOVERED_VERSION_CODES.get((package.strip(), version.strip()))


def parse_candidate(line: str) -> VersionCandidate | None:
    """Parse one non-log line from a Morphe/ReVanced list-versions command."""
    value = line.strip()
    if not value or value.casefold() in _UNRESTRICTED_POLICIES:
        return None
    if value.casefold().startswith(_LOG_PREFIXES):
        return None

    value = _PATCH_COUNT_RE.sub("", value).strip()
    # Some patch CLIs append a per-architecture versionCode table after
    # the actual versionName. Strip the annotation from the name, but
    # keep its codes: they are the compatibility constraint the CLI
    # itself enforces when filtering patches. When every ABI agrees
    # on one code it is the candidate's exact identity; when ABIs
    # disagree the distinct codes ride along as alternates so exact-
    # code routes can try each and provider votes outside the set can
    # be rejected (see cli_version_codes).
    annotated_codes = cli_version_codes(value)
    value = _VERSION_CODES_METADATA_RE.sub("", value).strip()
    annotation_code = annotated_codes[0] if len(annotated_codes) == 1 else None
    annotation_alternates = annotated_codes if len(annotated_codes) > 1 else ()

    match = _CODE_AND_NAME_RE.match(value)
    if match:
        name = match.group("name").strip()
        code = match.group("code")
        if code in name.split("."):
            # Display fragment, not a versionCode claim (audit A-C1-R):
            # some patch CLIs print "<fragment> (<name>)" where the
            # fragment is the name's own trailing dotted component —
            # Google News prints "931240252 (5.161.0.931240252)" whose
            # manifest versionCode is an unrelated 2022244226, and
            # CamScanner likewise.  Asserting the fragment as the code
            # would make identity matching reject the genuine APK, so
            # the candidate stays code-less here and resolution may
            # attach the real code later.  A fragment that is NOT a
            # name component (e.g. "2508 (6.106.7)") is a real code
            # claim and is kept as-is.
            return VersionCandidate(
                name=name, code=annotation_code,
                alternate_codes=annotation_alternates, raw=line,
            )
        return VersionCandidate(name=name, code=code, raw=line)

    match = _NAME_AND_CODE_RE.match(value)
    if match:
        name = match.group("name").strip()
        code = match.group("code")
        if code in name.split("."):
            # Same display-fragment rule as above, mirrored form.
            return VersionCandidate(
                name=name, code=annotation_code,
                alternate_codes=annotation_alternates, raw=line,
            )
        return VersionCandidate(name=name, code=code, raw=line)

    if value.isdigit():
        # Bare numeric line (audit B2-01): the value may be a
        # versionCode (Nova's ``88600``) or a numeric versionName
        # (Sleep's ``20260616``); parsing cannot tell which, so it must
        # not assert the value as the code.  Resolution attaches the
        # real manifest code from provider metadata, and only then does
        # matches() compare codes.
        return VersionCandidate(
            name=value, code=annotation_code,
            alternate_codes=annotation_alternates, raw=line,
        )
    if re.match(r"^\d", value):
        return VersionCandidate(
            name=value, code=annotation_code,
            alternate_codes=annotation_alternates, raw=line,
        )

    # Vendor version labels are not guaranteed to begin with a digit. Poweramp,
    # for example, reports ``build-1025-bundle-play``. Its embedded build number
    # is a display/build identifier, not Android versionCode (the corresponding
    # APK uses 1025004). Keep only the exact versionName here; a provider may
    # enrich the candidate with the real manifest versionCode once discovered.
    if _BUILD_VERSION_RE.match(value):
        return VersionCandidate(
            name=value, code=annotation_code,
            alternate_codes=annotation_alternates, raw=line,
        )
    return None


def parse_candidates(output: str) -> ParsedCandidates:
    """Parse compatible releases and retain only a fully recognized Any policy."""
    candidates: list[VersionCandidate] = []
    seen: set[tuple[str, str | None]] = set()
    unrestricted = False
    unrecognized = False

    for line in output.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        value = stripped.casefold()

        if value in _UNRESTRICTED_POLICIES:
            unrestricted = True
            continue

        candidate = parse_candidate(line)
        if candidate is not None:
            key = (candidate.name, candidate.code)
            if key not in seen:
                candidates.append(candidate)
                seen.add(key)
            continue

        # The CLI's human-readable heading is structural output, not a policy
        # value. Log-prefixed lines are likewise metadata. Anything else must
        # remain fail-closed so an upstream format change cannot silently turn
        # into an unrestricted APK selection.
        if (
            value in _LIST_VERSIONS_HEADINGS
            or value.startswith(_LOG_PREFIXES)
            or _BUNDLE_DESCRIPTOR_RE.match(stripped)
            or _UNIVERSAL_WARNING_RE.match(stripped)
        ):
            continue
        unrecognized = True

    return ParsedCandidates(
        candidates,
        unrestricted=unrestricted and not candidates and not unrecognized,
    )


def canonical_version(value: object) -> str:
    """Normalize provider-specific display text for stable update comparison."""
    text = str(value).strip()
    candidate = parse_candidate(text)
    return candidate.canonical if candidate else text


def classify_release_change(
    prev: VersionCandidate | None, cur: VersionCandidate
) -> str:
    """Compare a recorded release identity against a newly resolved one.

    Returns ``"updated"``, ``"unchanged"`` or ``"downgrade"``.  This is
    the single shared contract for update detection (A7-02 / B R7-B-06):
    the name AND the code decide together, so a versionName-preserving
    hotfix that only raises the versionCode is detected, and a rollback
    is never reported as an update.

    - No previous record: ``"updated"`` (first sighting).
    - Names differ: ``"updated"``, unless both codes are known and the
      new code is lower — a rollback to an older release under a
      different name is a ``"downgrade"``.
    - Same name, both codes known: the codes decide (higher →
      ``"updated"``, equal → ``"unchanged"``, lower → ``"downgrade"``).
    - Same name, previous code unknown (a legacy name-only record):
      ``"unchanged"`` — the old record cannot prove a code change, and
      treating the migration as an update would rebuild every app once
      for no reason.  The caller records the code-qualified value, so
      the next code change is detected.
    - Same name, current code unknown (a name-only source): ``"unchanged"``
      — a name-only source cannot evidence a code change.
    """
    if prev is None:
        return "updated"
    # PDCA P-35: when both versionCodes are known they decide first,
    # whatever the names say; equal codes are the same release even
    # if the name spelling differs.
    if prev.code and cur.code:
        if int(cur.code) > int(prev.code):
            return "updated"
        if int(cur.code) < int(prev.code):
            return "downgrade"
        return "unchanged"
    if prev.name != cur.name:
        # The codes do not both decide: fall back to the name order
        # instead of calling every name change an update.  A clearly
        # older name is a rollback (mirror rewind), an equivalent
        # spelling is unchanged, and only an unorderable or newer
        # name is an update.
        prev_key = version_name_order_key(prev.name)
        cur_key = version_name_order_key(cur.name)
        if prev_key is not None and cur_key is not None:
            if cur_key < prev_key:
                return "downgrade"
            if cur_key == prev_key:
                return "unchanged"
        return "updated"
    return "unchanged"


def pinned_candidate(config: dict) -> VersionCandidate | None:
    """Build a candidate from optional provider configuration pins."""
    name = str(config.get("version") or "").strip()
    code = str(config.get("version_code") or "").strip() or None
    if not name and code:
        name = code
    if not name:
        return None
    return VersionCandidate(name=name, code=code)


def configured_fallback_candidates(config: dict) -> list[VersionCandidate]:
    """Read explicitly approved older APK versions from provider config."""
    raw_values = config.get("fallback_versions") or []
    if not isinstance(raw_values, list):
        raise ValueError("fallback_versions must be a list")

    candidates: list[VersionCandidate] = []
    for value in raw_values:
        if isinstance(value, str):
            candidates.append(VersionCandidate(name=value))
        elif isinstance(value, dict) and value.get("name"):
            candidates.append(
                VersionCandidate(
                    name=str(value["name"]),
                    code=str(value["code"]) if value.get("code") else None,
                )
            )
        else:
            raise ValueError(
                "fallback_versions entries must be version strings or "
                "objects with a name"
            )
    return candidates
