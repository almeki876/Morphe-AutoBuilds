# Anddea Reseam project

Owner decision 2026-12-26: option A (implement Reseam support as a
project) plus an interim detection exception with a deadline.
Full build is not authorized by this document; existing legs and
fail-closed behavior are unchanged until each stage below is proven.

## Stage 1: interim exception (done in this change)

- `scripts/check_upstream_sources.py` registers one exact known
  shape: `anddea/revanced-patches`, major version 5, assets
  including `.reseam`. Until **2027-01-31** it is recorded as a
  health note (`decided-pending-Reseam`, `source_health_notes`
  output and the health summary), not a failure, so the source
  alert stops crying wolf every cycle and issue #1715 can close.
- Any new mismatch still alerts: another source, a v6 line, v5
  assets without `.reseam`, or the same shape after 2027-01-31
  (the failure then names the expired exception).
- The recorded tag stays `v4.4.0-dev.9`; YouTube 21.13.164 and
  YouTube Music 9.15.51 keep publishing from the old bundle.

## Stage 2: evidence gathered 2026-12-26

### Reseam CLI availability and digest pin

- Prebuilt `reseam-linux-x64` (Linux x86-64, needs 64-bit Java 17+)
  is published per release; v1.7.0 (2026-12-22) is current.
- Digest pin is feasible exactly like `cloudflared`: v1.7.0 asset
  size 25,477,520 bytes, SHA-256
  `b109d62044c0353e147fc077bd82301ee71b24cd2f1d444cdf511940db627995`,
  verified by downloading from two independent routes (Reseam CDN
  and the GitHub mirror) with identical hashes. The binary was
  hashed, not executed, on the maintainer VM.
- Registration plan: add `reseam-cli` to `tools-manifest.json`
  only together with the build wiring that consumes it, so current
  legs never fetch an unused tool. Auto-follow must verify a new
  CLI against the bundle engine version before moving the pin.

### patches.json resolution design

- `src/reseam_index.py` (new, not wired into any build path,
  `PUBLISHING_ENABLED = False`) parses the index fail-closed:
  bundle signer must equal the pinned anddea public key
  `db2e5a51...663241e` (never trusted from the index alone),
  every `download_url` must be https and end in `.reseam`,
  prereleases are never auto-adopted, latest stable wins.
- Verified against the real anddea v5.0.0 index: 323 patches,
  YouTube compatible 21.45.90 / 21.39.525 / 21.13.164 / 20.21.37 /
  20.05.46 / 19.28.42, YouTube Music 9.45.51 / 9.40.51 / 9.15.51 /
  8.30.54 / 8.28.54 / 8.12.54 / 7.25.53 / 6.20.51.
- Resolution flow for wiring: fetch index from the source release,
  `parse_index` with the pinned key, `latest_stable_release`,
  download the bundle, verify with `reseam patch --trust <key>`
  (the CLI enforces bundle signature), cache under the new kind.

### Bundle-kind registration plan

`.reseam` becomes a third bundle kind beside `.mpp`/`.rvp`, but
only for sources declared Reseam; the Morphe/ReVanced CLI paths
must never receive it. Registration points found by sweep:
`scripts/check_upstream_sources.py` (`_is_patch_asset_name`),
`scripts/download_all_tools.py`, `scripts/update_tool_manifest.py`,
`src/cli_launch.py` (`BUNDLE_SUFFIXES`), `src/patch_bundle_cache.py`,
`src/upstream_policy.py`, `src/downloader.py`,
`scripts/download_apks.py`, `scripts/detect_version_pinned.py`,
`src/__main__.py` bundle selection. Each gets the kind explicitly;
a mechanical test must prove a `.reseam` bundle cannot reach the
Morphe CLI launch path and vice versa.

### Option mapping inventory (52 options)

Checked mechanically against patches.json 5.0.0 with
`src/reseam_index.map_options` (every option is mapped or named
unmapped, never silently dropped):

- YouTube: 31/33 mapped (29 exact, 2 renamed:
  `Theme.darkThemeBackgroundColor -> darkThemeColor`,
  `lightThemeBackgroundColor -> lightThemeColor`).
  Unmapped: `Translations for YouTube.customTranslations`,
  `selectedTranslations` (only `selectedStringResources` remains).
- YouTube Music: 16/19 mapped (15 exact, 1 renamed:
  `Dark theme.darkThemeBackgroundColor -> Theme.darkThemeColor`).
  Unmapped: `Dark theme.materialYou`,
  `Translations for YouTube Music.customTranslations`,
  `selectedTranslations`.
- force_enable/required all exist in v5 (Custom branding,
  Change version code, Hide overlay filter, Hide player overlay
  filter, Disable music video in album). Of the YTM disable list,
  only `Spoof app version` still exists; `Enable compact dialog`,
  `Hide handle`, `Enable smooth transition animation`, and
  `Restore old comments popup panels` are gone upstream, so those
  disables must be retired explicitly, not carried silently.
- Open mapping questions for the 1-leg proof: custom icon asset
  path semantics (`customIcon`/`appIcon`), GmsCore package-name
  options under the new sign-in choices (GmsCore / Reseam Keyring /
  Google WebView; WebView carries an upstream security warning
  and stays off), and the INT_MAX version-code floor interaction.

### ECDSA signing key plan and user notice

- Reseam signs with an ECDSA P-256 key only; the current RSA
  keystore cannot be reused. Plan: generate one dedicated P-256
  keystore for the two anddea legs, store it as a repository
  secret through the existing secret-registration route (value
  never in code, logs, or chat), publish its certificate
  fingerprint in the release notes, and keep the old key for all
  other legs. Key loss = another signature break, so backup
  follows the existing keystore backup procedure before first use.
- Notice draft for the first Reseam release (EN):
  "YouTube (Anddea) and YouTube Music (Anddea) move to the Reseam
  patcher. The signing key changes, so Android cannot update the
  old RVA / RVA Music in place: export your settings backup
  (`.txt` backups are still accepted, new backups are `.json`),
  uninstall the old app, then install the new build. Other apps
  are unaffected."
- Notice draft (JA):
  「YouTube (Anddea) と YouTube Music (Anddea) は Reseam
  パッチャーへ移行します。署名鍵が変わるため、旧 RVA / RVA Music
  への上書き更新はできません。設定バックアップを書き出し
  （旧 .txt も読み込めます、新形式は .json）、旧アプリを
  アンインストールしてから新しいビルドを入れてください。
  他のアプリには影響しません。」

## Remaining steps and owners

1. Wire bundle kind + CLI pin + index resolution behind the
   not-publishing gate (implementer), with the kind-isolation
   mechanical test. Deadline: before 2027-01-31 exception expiry.
2. YouTube 1-leg target build proof only (no publish): pinned CLI,
   trust-verified bundle, mapped options, patch-applied evidence
   in the log (implementer; audit reviews the artefact).
3. ECDSA key generation + secret registration + backup proof
   (owner-approved secret route; value never recorded).
4. Only after 1-3: flip publishing for the two legs, ship with
   the notice above, watch the first slot and issue tracker.
5. Real-device confirmation stays separate and unproven until
   the owner runs the new builds; dev-era crash reports
   (global reference table overflow, 5.0.0-dev.4) are not yet
   proven fixed in v5.0.0 stable.
