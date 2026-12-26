import json, os, sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))

source_labels = {
    'morphe': 'Morphe',
    'revanced-anddea': 'Anddea',
    'lavinhoque33': 'lavinhoque33',
    'rushiranpise': 'rushiranpise',
    'rushiranpise-universal': 'rushiranpise universal',
    'hoomans': 'arandomhooman',
    'mwbra130': 'mwbra130',
    'rookie': 'RookieEnough',
    'durgesh0505': 'durgesh0505',
    'icysymmetra': 'icysymmetra',
    'ajstrick81': 'ajstrick81',
    'ajstrick81-clone': 'ajstrick81 (Clone)',
    'andrewliang25': 'andrewliang25',
    'semicoloncolonel': 'semicoloncolonel',
    'amfakh': 'amfakh',
    'gindoki19': 'ginDoki19',
    'docbt': 'docbt',
    'v4n1x': 'V4n1X',
    'rimixyz': 'rimixyz',
    'fluffy': 'rabilrbl',
    'quantro': 'Quantro100',
    'lain': 'kiraio-moe',
    'jason': 'jasonwu1994',
    'adobo': 'jkennethcarino',
    'morning-entree': 'Entree3k',
    'rambler-enhancements': 'abotmaker',
    'gboard-tweaks': 'leverageinventions',
    'encarnian': 'encarnian',
    'pixelboard': 'Akshayykadam',
    'panta': 'nanbeimerco',
    'gboard-samsung': 'vortexnode',
    'bholey': 'BholeyKaBhakt',
    'paresh': 'Paresh-Maheshwari',
    'dh6k': 'dh6k',
    'shaun-the-sheep-patches': 'shaun-the-sheep-patches',
    'callmebeyonder': 'callMeBeyonder',
    'd3vv3': 'd3vv3',
}

GBOARD_SOURCES = (
    'jason', 'adobo', 'morning-entree', 'rambler-enhancements',
    'gboard-tweaks', 'encarnian',
)
GBOARD_SOURCE_LABEL = (
    'jasonwu1994 + jkennethcarino + Entree3k + abotmaker + '
    'leverageinventions + encarnian'
)
# One leg, several patch sources (integrated build). Primary source is
# the matrix identity; any group source update rebuilds the same APK.
MULTI_SOURCE_GROUPS = {
    'gboard': (GBOARD_SOURCES, GBOARD_SOURCE_LABEL),
    'mi-fitness': (('callmebeyonder', 'd3vv3'), 'callMeBeyonder + d3vv3'),
}


def collapse_gboard_multi_source(items, all_config_items):
    """Represent multi-source apps as one chained build target each."""
    result = list(items)
    for app, (sources, label) in MULTI_SOURCE_GROUPS.items():
        selected = [
            item for item in result
            if item.get('app_name') == app and item.get('source') in sources
        ]
        if not selected:
            continue
        primary = next(
            (
                item for item in all_config_items
                if item.get('app_name') == app
                and item.get('source') == sources[0]
            ),
            None,
        )
        if primary is None:
            raise RuntimeError(
                f'{app} multi-source build requires the {sources[0]} config entry'
            )
        integrated = dict(primary)
        integrated['patch_sources'] = list(sources)
        integrated['source_label'] = label
        result = [
            item for item in result
            if not (
                item.get('app_name') == app and item.get('source') in sources
            )
        ] + [integrated]
    return result


with open("./my-patch-config.json", encoding="utf-8") as config_file:
    all_items = json.load(config_file)["patch_list"]


def is_enabled(item):
    """Return whether a configured app/source pair belongs in the matrix."""
    return item.get("enabled", True) is not False and item.get("skip_build", False) is not True

build_all_sources = os.environ.get('BUILD_ALL_SOURCES', 'false') == 'true'
updated_sources = {
    source.strip()
    for source in os.environ.get('UPDATED_SOURCES', '').split(',')
    if source.strip()
}
updated_apps = {
    app.strip()
    for app in os.environ.get('UPDATED_APPS', '').split(',')
    if app.strip()
}
# APK_UPDATED_APPS arrives as a JSON array (build.yml input contract);
# accept a comma list too.  It used to be passed in but ignored here,
# so an APK-only dispatch silently produced an empty matrix.
_apk_updated_raw = os.environ.get('APK_UPDATED_APPS', '').strip()
if _apk_updated_raw:
    try:
        _apk_updated = json.loads(_apk_updated_raw)
    except json.JSONDecodeError:
        _apk_updated = None
    if isinstance(_apk_updated, list):
        updated_apps.update(
            str(app).strip() for app in _apk_updated if str(app).strip()
        )
    else:
        updated_apps.update(
            app.strip() for app in _apk_updated_raw.split(',') if app.strip()
        )

# Targets were explicitly requested (P-59): an empty matrix then means
# "updates existed but nothing will be published", which must fail
# instead of ending green with zero releases.  No request at all
# (e.g. a resume run) may legitimately stay empty.
targets_requested = build_all_sources or bool(updated_sources) or bool(updated_apps)

if build_all_sources:
    matrix = [i for i in all_items if is_enabled(i)]
elif updated_sources or updated_apps:
    matrix = [
        i for i in all_items
        if is_enabled(i)
        and (
            i['source'] in updated_sources
            or i['app_name'] in updated_apps
        )
    ]
else:
    matrix = []

matrix = collapse_gboard_multi_source(matrix, all_items)

resolved_env = (
    os.environ.get("RESOLVED_SOURCES", "").strip()
    or os.environ.get("SOURCE_TAGS_JSON", "").strip()
)
if resolved_env:
    try:
        parsed = json.loads(resolved_env)
        if isinstance(parsed, dict):
            available_sources = set(parsed.keys())
        elif isinstance(parsed, list):
            available_sources = set(parsed)
        else:
            raise ValueError(
                f"resolved sources must be a JSON object or array, "
                f"got {type(parsed).__name__}"
            )
    except Exception as e:
        # Fail closed (RC-C V-A8): a parse failure used to mean
        # include-ALL, re-adding failed sources to the matrix on
        # stale cached tools.  A corrupt value is a pipeline error.
        print(f"::error::Could not parse resolved sources: {e}", file=sys.stderr)
        sys.exit(1)
else:
    available_sources = None

excluded_unresolved = []
if available_sources is not None:
    filtered = []
    for item in matrix:
        patch_sources = item.get("patch_sources")
        if patch_sources:
            is_available = all(s in available_sources for s in patch_sources)
        else:
            is_available = item.get("source") in available_sources

        if is_available:
            filtered.append(item)
        else:
            excluded_unresolved.append(
                f"{item.get('app_name')} ({item.get('source')})"
            )
            print(
                f"INFO: Excluding {item.get('app_name')} ({item.get('source')}): "
                f"source not available/unresolved",
                file=sys.stderr,
            )
    matrix = filtered

for item in matrix:
    item.setdefault('source_label', source_labels.get(item['source'], item['source']))

# Requested names with no enabled config entry are input typos or
# stale dispatches; surface them even when other targets still build.
configured_sources = {i['source'] for i in all_items if is_enabled(i)}
configured_apps = {i['app_name'] for i in all_items if is_enabled(i)}
unknown_sources = sorted(updated_sources - configured_sources)
unknown_apps = sorted(updated_apps - configured_apps)
if unknown_sources:
    print(
        f"::warning::Requested source(s) with no enabled build target: "
        f"{', '.join(unknown_sources)}",
        file=sys.stderr,
    )
if unknown_apps:
    print(
        f"::warning::Requested app(s) with no enabled build target: "
        f"{', '.join(unknown_apps)}",
        file=sys.stderr,
    )

with open(os.environ['GITHUB_OUTPUT'], 'a') as f:
    f.write(f"matrix={json.dumps(matrix)}\n")

if not matrix:
    if targets_requested:
        reasons = []
        if unknown_sources:
            reasons.append(f"unknown source(s): {', '.join(unknown_sources)}")
        if unknown_apps:
            reasons.append(f"unknown app(s): {', '.join(unknown_apps)}")
        if excluded_unresolved:
            reasons.append(
                "all selected target(s) excluded as unresolved: "
                + ", ".join(excluded_unresolved)
            )
        if build_all_sources and not reasons:
            reasons.append("no enabled build targets in the configuration")
        print(
            "::error::Build targets were requested "
            f"(build_all_sources={build_all_sources}, "
            f"updated_sources={sorted(updated_sources)}, "
            f"updated_apps={sorted(updated_apps)}) but the matrix is "
            "empty; nothing would be published. "
            + ("; ".join(reasons) or "No selected target survived filtering."),
            file=sys.stderr,
        )
        sys.exit(1)
    print('WARNING: No sources or apps were updated - matrix is empty.', file=sys.stderr)
