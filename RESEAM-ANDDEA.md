# Anddea Reseam support

Owner decision 2026-12-26: anddea legs build and publish through
Reseam as the normal path. There is no interim exception, no
publishing gate, and no silent hold on the old bundle: a newer
anddea release dispatches like any other source update, and a
failed Reseam build fails that leg loudly.

## Wiring

- `sources/revanced-anddea.json`: CLI repo is `Reseam/reseam`,
  patch repo is `anddea/revanced-patches`.
- Reseam CLI v1.7.0 `reseam-linux-x64` is pinned in
  `tools-manifest.json` (`reseam-cli`, SHA-256
  `b109d62044c0353e147fc077bd82301ee71b24cd2f1d444cdf511940db627995`,
  verified from the GitHub API asset digest plus CDN and GitHub
  mirror downloads, all agreeing).
- Tool download fetches `rvx-patches.reseam` + `patches.json`
  (both digest-verified from the release), validates the index
  fail-closed in `src/reseam_index.py` (pinned bundle signer
  `db2e5a51...663241e`, https `.reseam` only, latest stable must
  equal the resolved tag; prereleases never auto-adopted), and
  converts it to `patches-list.json` shape so dynamic patch
  selection and compatible-version resolution keep one code path.
  Compatible versions come from the index (YouTube up to
  21.45.90, YouTube Music up to 9.45.51 at v5.0.0); the
  bundle-specified latest version is fetched first, with the
  existing cache fallback and below-maximum warning.
- `.reseam` is a registered bundle kind across detection
  (`check_upstream_sources`), download, cache, version-pinned
  detection, and build paths. It is never handed to the
  Morphe/ReVanced CLI launch path, and `.mpp`/`.rvp` bundles are
  never handed to Reseam (kind isolation is mechanical-tested).
- Patching runs `reseam patch --preset none` with one explicit
  `--enable <bundle>/<id>` per selected patch, `--trust` pinned
  to the anddea signer, and no `--leave-out-failed`: any selected
  patch failing exits nonzero and writes nothing.
- Options are mapped through `src/reseam_index.map_options`:
  renames applied (`Theme.darkThemeBackgroundColor ->
  darkThemeColor`, `lightThemeBackgroundColor -> lightThemeColor`,
  `Dark theme.darkThemeBackgroundColor -> Theme.darkThemeColor`),
  `appIcon=custom` set so the custom icon folder is used, and
  removed options excluded only with a recorded reason
  (`OPTION_EXCLUSIONS`: Translations `customTranslations` /
  `selectedTranslations`, superseded by `selectedStringResources`;
  `Dark theme.materialYou`, recorded false). Anything else
  unmapped fails the build instead of dropping silently.
  YouTube Music disables that vanished upstream (Enable compact
  dialog, Hide handle, Enable smooth transition animation,
  Restore old comments popup panels) were retired from
  `my-patch-config.json`; `Spoof app version` stays disabled.

## Signing

Reseam signs its output with an ECDSA key it creates beside the
output. That throwaway key is deleted and the pipeline re-signs
with the repository public keystore (same key as every other
leg), so RVA / RVA Music keep updating in place: no reinstall,
no new secret, no signing-key change for users. The release
notes carry this notice in English and Japanese whenever an
anddea leg is included.

## Proof

A YouTube-only target build (no full build) is the proof gate:
patches applied in the log, published version at the
bundle-specified latest compatible, VirusTotal clean
(fail-closed, 90-day freshness unchanged). Real-device
confirmation stays separate and unproven until the owner runs
the new build.
