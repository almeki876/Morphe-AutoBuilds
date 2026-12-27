# Morphe AutoBuilds: Setup and Operations

English | [日本語](SETUP.ja.md)

This guide is for people who want to fork, change, or maintain this repository. If you only want to install an APK, start with the [user guide](README.md).

## What this repository does

The GitHub Actions workflows select apps and patch sources, obtain a compatible original APK, apply community patches, verify the result, and publish successful APKs as GitHub Releases. A run can publish the apps that succeeded even if another app failed.

The main files and folders are:

| Path | Purpose |
| --- | --- |
| `my-patch-config.json` | Apps and patch sources to build |
| `arch-config.json` | APK architectures to produce |
| `app-metadata/` | Package IDs and download rules shared by providers. Only apps that need non-default rules have a file; a missing file means the defaults (`provider-chain`, no exclusions) apply |
| `apps/<provider>/` | Settings for individual APK providers |
| `sources/` | Patch CLI and patch-bundle sources |
| `src/` | Shared provider, version, download, patch, and build code |
| `scripts/` | Workflow commands and tools for manual diagnosis |
| `.github/workflows/` | When workflows run and how jobs are connected |
| `tests/` | Regression tests |

The root `patches-list.json` is a legacy snapshot kept for reference; the build reads each bundle's own `tools/<source>/patches-list.json` at build time, not the root file.

Put complex decisions and network operations in `src/` or `scripts/`, not in long YAML blocks. Workflows should mainly describe when to run a task and which script to call.

Workflows that need Python use the shared `.github/actions/setup-python-project` composite action. It selects Python 3.11 and can install `requirements.txt` when the job needs project dependencies; set `install-dependencies: 'false'` for standard-library-only tasks. This keeps Python versions and dependency setup consistent without installing packages in every job.

## GitHub Actions: which workflow should I run?

The Actions page keeps the main build, a one-click full build, validation, and maintenance tasks separate:

| Workflow | When to use it |
| --- | --- |
| `Build and Release APKs` (`build.yml`) | Builds and releases selected apps, usually started automatically when updates are found. |
| `Build All Apps` (`build-all-apps.yml`) | One-click manual entry point that starts `build.yml` for every enabled app/source. |
| `Repository Validation` (`configuration-check.yml`) | Runs automatically for pushes to the main branches and pull requests. |
| `Repository Operations` (`operations.yml`) | Runs scheduled maintenance or a selected manual maintenance task. |
| `Scheduled Run Watch` (`scheduled-run-watch.yml`) | Alerts when a scheduled operations/build run fails or a daily slot never runs; closes its issues on recovery. |
| `Dependabot Auto-merge and Maintenance Reminders` (`dependabot-automerge.yml`) | Auto-merges eligible Dependabot PRs and files weekly maintenance reminders. |
| `Search Site` (`search-site.yml`) | Regenerates the GitHub Pages search site (`docs/`) daily at 23:30 JST, on relevant pushes, and after every published build (dispatched by build.yml); commits only when validation passes. |

Use `Build All Apps` when you want to rebuild everything; it does not share the maintenance task selector. A full build also starts automatically when the commit message subject of a commit pushed to `main` starts with the standalone marker `[BuildAllApps]`; a mere mention of `BuildAllApps` never starts one. A `[skip ci]` in the push message vetoes that trigger; the build workflow's own commits already carry `[skip ci]`, so they never start a full build.

### Dispatch inputs for `Build and Release APKs` (`build.yml`)

When you run `build.yml` by hand (**Actions → Build and Release APKs → Run workflow**), these inputs control what the run does. A scheduled or dispatched run from `check-upstream` fills them in for you.

| Input | Default | Effect |
| --- | --- | --- |
| `source_tags` | `{}` | JSON object of patch source names to exact patch Release tags. |
| `apk_updated_apps` | `[]` | JSON array of apps whose APK was updated; scopes the run to those apps, like `updated_apps`. |
| `build_all_sources` | `false` | `true` builds every enabled app/source entry in `my-patch-config.json`. Requires `confirm_full_build`. |
| `updated_sources` | (empty) | Comma-separated patch sources to build incrementally. |
| `updated_apps` | (empty) | Comma-separated apps whose base APK was updated; only those apps are built. |
| `verify_mode` | `full` | `full` runs the normal build and release. `download-probe` only checks whether the base APKs of `updated_apps` can be downloaded; it does no patching, VirusTotal scan, release, or state updates. |
| `confirm_full_build` | `false` | Must be `true` when `build_all_sources` is `true`; guards against accidental full builds. |
| `resume_draft_tag` | (empty) | Publish this existing draft tag without downloading, building, or scanning again (collect, base-APK VirusTotal gate, create-release only). Requires `verify_mode=full`. |
| `resume_force` | `false` | Bypass the resume retry guard (attempt cap / minimum interval for the same draft tag). Use only after the cause of repeated resume failures is fixed. |
| `scheduled_origin` | (empty) | Run ID of the scheduled operations run that dispatched this build (empty for manual dispatch). Lets the scheduled-run watch treat this build as scheduled. |

Select **Repository Operations → Run workflow** and choose one task from the `task` menu:

| Task | Purpose |
| --- | --- |
| `check-upstream` | Checks patch and APK updates; starts a build when changes are found. Runs automatically every day at 23:00 Japan time. |
| `provider-health` | Checks APK providers and build tools. Runs weekly (Mon 01:17 JST) and can be dispatched manually. |
| `tool-manifest` | Runs only the pinned-tool version tracking (`update-tool-manifest`) without the update check. |
| `refresh-download-links` | Regenerates the English and Japanese APK catalogs. Manual only; successful build-state updates also refresh both catalogs. |
| `verify-download-links` | Verifies the catalog download links and repairs the ones that no longer resolve. Runs automatically on the schedule below; can also be dispatched manually. |
| `diagnose-google-play` | Diagnoses Google Play downloads for the supplied packages and optional version code. |
| `verify-japan-egress` | Checks the Tailscale connection and confirms the outbound IP is in Japan. |
| `rebuild-release-details` | Regenerates details for an existing Release from the transfer assets stored on that Release. Requires `release_tag` and `run_id`. |
| `register-google-play` | Registers the Google account used by gplaydl. Requires `expected_email`. |
| `backup-repository` | Mirrors the cache drafts and code to the backup repository (see Backup and restore). Runs in the 00:37 JST slot; can also be dispatched manually. |
| `housekeeping` | Runs the whole 00:37 JST housekeeping slot (`update-tool-manifest`, `verify-download-links`, `backup-repository`) in one dispatch. The external cron claims the slot with `slot=external-0037-jst`; a manual dispatch keeps `slot=manual` and never claims the slot. |

Keep the full-build entry point separate from maintenance operations. Two scheduled slots run each day (Japan time): the 23:00 slot runs `check-upstream` together with the automatic pinned-tool version tracking (`update-tool-manifest`, also selectable alone as the `tool-manifest` task), and the 00:37 slot runs `verify-download-links`, `backup-repository` (the cache/code backup described below), and the pinned-tool tracking again. Repository checks that are not part of the build (Repository Validation on push/PR, Dependabot, and the weekly maintenance reminders) run after midnight Japan time where they are scheduled. Every other task runs only when dispatched manually; use manual diagnostic or account-registration tasks only when needed.

The 23:00 JST slot's primary trigger is an external cron (Cloudflare Worker) that dispatches `operations.yml` with `task=check-upstream` and `slot=external-2300-jst` at 23:00 JST, because GitHub's own schedule often starts hours late. The GitHub schedule for the same slot stays as backup: the check-slot guard (`check-slot-guard`, `scripts/check_slot_guard.py`) lets exactly one claimant run the heavy chain — if the external run succeeded, the delayed schedule skips; if it failed or never ran, the delayed schedule proceeds as the backup. Humans dispatching manually keep `slot=manual` and never claim the slot.

The 00:37 JST housekeeping slot works the same way: the external cron dispatches `task=housekeeping` with `slot=external-0037-jst` at 00:37 JST, the GitHub schedule stays as backup, and the housekeeping slot guard (`housekeeping-slot-guard`, `scripts/housekeeping_slot_guard.py`) decides per housekeeping job from run history — a job that already succeeded for the slot (in particular the backup) never runs again, a still-running claimant is waited out, and a failed or absent external run lets the delayed schedule proceed as the backup for the jobs that did not succeed.

Patch sources are not all on GitHub: a `sources/<name>.json` entry may carry `"gitlab": true` (gindoki19, paresh) or `"codeberg": true` (hoodles) to resolve releases from that host instead. The source *name* is the stable key used in state and catalogs; only the `user`/`repo` coordinates point at the host. GitLab/Codeberg patch bundles have no publisher asset digests, so they are pinned in `tools-manifest.json` like tools.

## Asset transfer via draft releases

Large transfers go through draft releases, not Actions artifacts. Artifact storage quota was exhausted by gigabyte APK artifacts in December 2026 (even a tiny upload then failed), while release assets are not quota-limited. Each full build creates one draft release for its tag and uses it as the transfer hub: jobs upload finished APKs and per-app status payloads as assets named `ci-transfer-*`, downstream jobs collect them back, and the final step deletes the transfer assets and publishes the draft. A failed or cancelled run leaves its draft behind; a later full run deletes other runs' leftover drafts automatically once they are at least 24 hours old (younger leftovers are kept). The cache drafts (`Automated patch bundle cache`, `Automated base APK cache`) are separate and are never swept. Download-probe runs create no draft.

Artifacts are still used, but only in bounded forms (PDCA P-93 inventory, 2026-12-15): small per-leg metadata/status payloads (`leg-meta-*`, `leg-status-*`) and API-count files (`api-count-*`) (retention 1 day), the shared base-APK cache asset snapshot (1 day), tripwire log archives (14 days, only when tripped), and one deliberate exception — the build leg's handover artifact carries the patched APK (`build-output-*`, retention 1 day, no compression) because the build leg must not hold the draft write token. Keep every artifact at retention 1 day (tripwire logs excepted) and do not add another APK-bearing artifact; the footprint bound is what keeps the quota premise from recurring. Actual artifact-storage usage is not measurable from the repository, so treat any new large artifact as a quota risk until measured.

Manual build dispatches go through `python3 scripts/dispatch_build.py --repo <owner/repo> ...` (PDCA P-51), which applies the same API-quota and duplicate-dispatch guards as the scheduled path. A direct `gh workflow run build.yml` still re-checks quota at the build entry, but skips the duplicate check.

## release-details archive retention

`release-details/` is the committed per-release evidence archive (51 releases, ~45 MB at 2026-12-25, approaching the ~64 MB revisit threshold below). It is load-bearing: versionCode floor seeding/repair, release-details rebuilds, and the app-status catalog read it. Retention policy (PDCA P-82): keep every release; do not prune by age. The cost is checkout size on every job, mitigated where a job needs almost nothing (the tripwire job sparse-checks-out only its monitor script). Revisit only when the archive passes ~64 MB, and then only with a migration that preserves floor seeding and rebuild inputs (for example moving old releases to a draft-release asset archive) — never by deleting directories outright.

## Before changing a workflow

`build.yml` coordinates the build pipeline. Keep download, version resolution, VirusTotal, and state-saving logic in Python modules or scripts when possible.

- Do not duplicate the same operation across multiple workflows.
- Avoid putting long Python programs directly in workflow YAML.
- Give credentials only to the steps that need them.
- Use `continue-on-error` only when a later step explicitly checks the result.
- Give fallback paths a timeout and a clear stopping condition.
- If a workflow's displayed name changes, update any `workflow_run.workflows` references.
- If a workflow filename changes, check references in badges, `gh workflow run` commands, tests, and documentation.

## Required GitHub Secrets and Variables

Add these under the repository's **Settings → Secrets and variables → Actions**. The workflows that use each value will fail or skip their related feature if it is missing.

### Repository secrets

| Secret | Purpose |
| --- | --- |
| `PAT` | Reads private patch sources, updates secrets during Google Play account registration, and writes the cache/code backup to the backup repository |
| `VIRUSTOTAL_API_KEY` | Scans the original, unpatched APK. Multiple keys may be comma- or newline-separated; on a quota error the next key takes over |
| `VIRUSTOTAL_API_KEY_2` / `VIRUSTOTAL_API_KEY_3` | Optional spare VirusTotal keys in separate secrets (the primary secret cannot be read back to append to it). Combined with `VIRUSTOTAL_API_KEY` into one rotation ring; either spare alone also enables scanning |
| `GPLAYDL_API_KEY` | Downloads apps from Google Play with gplaydl |
| `GPLAY_EMAIL` | Email address of the registered Google Play account |
| `GPLAY_AAS_TOKEN` | AAS token obtained through the gplaydl Authenticator |
| `TS_OAUTH_CLIENT_ID` | Connects GitHub Actions to Tailscale |
| `TS_OAUTH_SECRET` | Connects GitHub Actions to Tailscale |
| `BACKUP_REPO` | Backup repository (`owner/repo`) for the cache/code mirror; the destination is named only in this secret, never in code or docs |
| `REGISTRATION_URL_WEBHOOK_URL` | Private operator webhook required before Google Play account registration can run |

### Repository variables

| Variable | Purpose |
| --- | --- |
| `TS_EXIT_NODE` | Tailscale exit node in Japan |
| `GPLAYDL_PREFERRED_PROFILE` | Preferred Google Play device profile; auto-selected if unset |
| `AURORA_DISPENSER_URL` | Google Play dispenser URL for the gplaydl route; the dispenser route is skipped when unset |

Never put secret values in logs, issues, or commits. If a secret is exposed, replace it immediately.

## Google Play download flow

Before requesting an exact Google Play version, the build resolves and checks the Android `versionCode` that matches the `versionName` accepted by the patch CLI.

`src/providers.py` can fill in a `versionCode` for the same `versionName`; it does not change the version that the patches support. If the matching code cannot be confirmed, the build does not guess a nearby version.

`src/aurora_play.py` handles Google Play downloads. When the version code is known, it passes `-v <versionCode>` to gplaydl to request that exact version. The usual fallback order is:

1. gplaydl
2. playfetch
3. apkeep
4. gplaydl with a fresh device profile, when needed

Each command has a timeout, and the whole Google Play attempt has a time budget. A failed download path should not wait indefinitely.

### Google Play dispenser (`AURORA_DISPENSER_URL`)

`AURORA_DISPENSER_URL` is a repository variable holding the URL of the Google Play dispenser used by the gplaydl route. Set it under **Settings → Secrets and variables → Actions → Variables**. When it is set, the build passes the URL to gplaydl with `--dispenser`; when it is unset, gplaydl runs without `--dispenser`, so the dispenser route is skipped and the build falls back to the other Google Play routes above.

## APK download fallback

The build tries these routes in order:

1. Google Play from the normal GitHub Actions runner.
2. If that fails, connect to the Tailscale exit node in Japan, confirm the Japan egress IP, and try Google Play again.
3. If Google Play still fails, try the configured APK providers and mirrors from the normal runner.
4. If the normal runner is blocked by a CDN or similar service, retry the provider chain once through Tailscale in Japan.

The final provider retry skips Google Play. This prevents a retry loop and avoids reconnecting to Google Play unnecessarily.

HTTP providers download to a temporary `.part` file. The build checks the content length, APK/ZIP format, and package/version identity before accepting the file. An interrupted download or an HTML error page must not be treated as an APK.

## Apps restricted to Japan

Some apps, such as ゆうちょ通帳 and ゆうちょ認証, have regional availability restrictions in Google Play. Keep the Tailscale exit node in Japan available as a download route.

The Google account used for builds must also be able to access the app in the Japanese Google Play store. After connecting to Tailscale, `scripts/verify_japan_egress.py` checks that the public IP is in Japan before the workflow uses account credentials.

## VirusTotal checks

Before release, the workflow checks the SHA-256 hash of each original, unpatched base APK:

1. Look for the hash in the persistent cache.
2. If it is not cached, ask VirusTotal whether the file is already known.
3. Upload only hashes that VirusTotal does not know.
4. Poll newly started analyses together.
5. Save successful results to the cache.

Results are tracked per file name in addition to the hash, so a base APK shared by several patch sources keeps a scan result for each of them.

Google Play split APKs are combined deterministically into an `.apks` archive, so the same APK set produces the same hash even if runner or file timestamps differ. Successful VirusTotal results are also saved as a Release asset so they can be reused if the Actions cache is lost. If the scan for an app cannot be completed, that app is held back (fail-closed per app) and the remaining apps still publish; the held app is reported in an issue. Engines that return `type-unsupported` do not count toward the verdict at all (owner decision 2026-12-15): the verdict is derived from completed engines only, with a minimum completed-engine floor, and more failures/timeouts than completions makes the verdict `unknown` and holds the app. Only the original, unpatched APK is scanned; patched APKs are not VirusTotal-inspected.

When an engine verdict withholds an app, the workflow automatically records one verdict-recheck draft issue per (SHA-256, engine) pair, at most once ever, with a neutral request text that does not assert a false positive. No email is sent automatically: sending requires explicit human approval, a verified vendor contact, an approved mail route, a still-current verdict, and confirmation that the same pair was not already mailed. The safety conditions and the prepared draft are recorded in the issue itself.

## Registering a Google Play account

1. Add `GPLAYDL_API_KEY` as a repository secret.
2. In `Repository Operations`, select `register-google-play`.
3. Enter the account email in `expected_email`.
4. Follow the temporary Authenticator URL shown in the job summary using the official gplaydl Authenticator.
5. Add the requested account.
6. Confirm that the workflow saved `GPLAY_EMAIL` and `GPLAY_AAS_TOKEN` as repository secrets.

Do not continue using the temporary URL after registration.

## First-time setup

1. Enable GitHub Actions for the repository.
2. Configure the secrets and variables listed above.
3. Run `python3 scripts/validate_repository.py` and resolve any reported errors.
4. Check the `Repository Validation` workflow.
5. In `Repository Operations`, run `verify-japan-egress` to verify the Tailscale Japan route.
6. Register a Google Play account if the selected apps require it.
7. Run `Build All Apps` and check the Release and job summaries.

## Local checks

Before opening a pull request, run:

```bash
pip install --require-hashes -r requirements.txt
python3 scripts/validate_repository.py
python3 scripts/check_docs_consistency.py
python3 scripts/check_test_count.py
python3 -m compileall -q src scripts tests
python3 -m unittest discover tests -t .
python3 scripts/ci_fast_gate.py
```

The `Repository Validation` workflow runs the corresponding configuration, syntax, and unit-test checks on GitHub Actions.

## Diagnosing an APK provider

Use `scripts/probe_apk_sources.py` to inspect provider URL resolution or CDN responses. It is a maintenance tool, not a step in every build.

```bash
python3 scripts/probe_apk_sources.py \
  --app nova \
  --version 8.8.6 \
  --code 88600
```

Without `--download-dir`, the script checks only the first bytes from the resolved URL and verifies that the response looks like an APK archive. Use it when investigating a provider change.

## Rules for configuration changes

- Keep package IDs consistent across providers for the same app.
- Do not replace the version accepted by the patch CLI with another version.
- Do not pin `version_code` in a configuration file.
- Do not report a failed download as successful by substituting a newer version.
- Do not cache provider HTML pages or invalid APK files.
- Never print Google Play, Tailscale, or VirusTotal secrets in logs.
- Move complex workflow decisions into a script or module rather than adding long YAML logic.

## Scheduled updates and saved state

The `check-upstream` task in `Repository Operations` checks patch sources and APK updates every day at 23:00 Japan time (owner decision 2026-12-15; this replaced the former every-two-days schedule, whose day-of-month cron also wobbled at month boundaries). It dispatches `build.yml` only for changed targets, so a daily check does not mean a daily full build. The automatic pinned-tool version tracking runs in the same 23:00 slot (and again in the 00:37 slot, which also runs the download-link verification and the backup described above); provider health runs weekly (Mon 01:17 JST); every other operations task runs only when dispatched manually.

Successful build state is saved in `last-tags.json`. If another workflow pushes to `main` at the same time, the state-saving script reapplies only this run's changes to the latest `main` before pushing. It does not force-push.

Provider health is saved alongside it in `provider-health-state.json`: download legs record each provider attempt, and the persist step merges those outcomes into a circuit-breaker state. A provider with 3 consecutive failures (configurable via `PROVIDER_BREAKER_THRESHOLD`) is skipped for a cooldown (`PROVIDER_BREAKER_COOLDOWN_SECONDS`, default 1 hour), then probed once. The breaker only ever skips providers — downloads still succeed or fail on their own bytes, and if every provider were circuit-open the full chain would still be attempted.

### Cache draft policy

Three never-published draft releases act as durable caches. Their policy lives in `src/cache_policy.py`:

| Draft tag | Contents | Bound |
|---|---|---|
| `base-apk-cache-v4-ja-jp-px9a-split` | Original APK inputs | Newest 10 versions per package (`BASE_APK_CACHE_KEEP`); optional total cap `BASE_APK_CACHE_MAX_BYTES` |
| `patch-bundle-cache-v1` | Patch bundle files | Newest complete bundle per source |
| `job-log-archive-v1` | Job log evidence bundles | Age retention 45 days (structured per-leg reports 60 days), at most 800 assets |

Every cache tag follows the naming standard `<name>-v<N>[-<qualifier>...]`. Pruning never deletes the newest complete version of a package or source, and the staging/update scripts log the total cached bytes on every run.

### Backup and restore

The 00:37 JST housekeeping slot (and a manual `backup-repository` dispatch) runs `scripts/backup_cache_drafts.py`, which mirrors the two cache drafts above (not the job-log archive) and the code itself to a private repository on a different account (named only in the `BACKUP_REPO` secret, never in this public code):

- Each cache draft is mirrored to a same-named draft in the backup repository. Names, SHA-256 digests and sizes are compared first, so only changed assets move; assets that disappeared at home are removed from the mirror.
- The current `main` commit is pushed to the `almeki-main` branch of the backup repository — fast-forward only, never forced.

A backup failure opens (or updates) an issue and a later success closes it, so the backup cannot die silently; it still never blocks the build itself. It authenticates to the home repository with the workflow token and to the backup repository with the `PAT` secret (passed in as `BACKUP_REPO_TOKEN`). That PAT needs Contents Read and write and Workflows Read and write on the backup repository only — without the Workflows permission GitHub rejects the code mirror because it contains `.github/workflows/*`.

If the primary account is ever lost, restore in this order:

1. Caches: from a checkout of the new home repository, run `GH_TOKEN=<new home token> BACKUP_REPO_TOKEN=<backup account token> python3 scripts/backup_cache_drafts.py --repo <new home repository> --restore`. Both cache drafts are mirrored back from the backup repository. Restore failures exit non-zero on purpose — this step is run by a person, not by a schedule.
2. Code: clone the backup repository, check out `almeki-main`, re-point `origin` at the new home repository, and push it as `main`.

## Releases and partial failures

A release is created only when:

- At least one APK in the build scope completed.
- The VirusTotal scan for the original APK succeeded.
- Package and version identity checks passed.

If some apps fail, the release may contain only the APKs that completed successfully. Per-app build results travel with the run's draft release (see "Asset transfer via draft releases") and the issue reporter contains failure details. When a later build succeeds for that app or patch source, the open failure issue is closed automatically with a recovery note.

## Maintenance tasks

### `diagnose-google-play`

Use this to investigate why Google Play cannot provide a specific package and `versionCode`. It does not replace a normal build.

### `verify-japan-egress`

Use this to check the Tailscale connection, selected exit node, and Japan IP independently. It helps distinguish a Google Play issue from a Tailscale issue.

### `provider-health`

This probes build tools and APK providers when dispatched manually (it is not on a schedule). It is intended to identify wider provider problems, not to diagnose a one-off failure in a normal build.

## Credential expiry ledger

No secret values belong in this table. The machine-readable source is
`scripts/check_maintenance_ledger.py`; the weekly reminder job in
`.github/workflows/dependabot-automerge.yml` (Monday 00:30 Japan time)
opens or updates one issue when an item is due within 30 days.
Expiries marked "unrecorded" were never written down before
2026-12-15: by the review-by date, record the real expiry in the
ledger script and here, or rotate the credential.

| Item | Expires | Review by | Renew / review at |
| --- | --- | --- | --- |
| `PAT` | unrecorded | 2027-06-15 | GitHub account settings, Developer settings, Personal access tokens; then update the `PAT` secret |
| `TS_OAUTH_SECRET` | unrecorded | 2027-06-15 | Tailscale admin console, Settings, OAuth clients; then update `TS_OAUTH_CLIENT_ID` / `TS_OAUTH_SECRET` |
| `GPLAY_AAS_TOKEN` | unrecorded | 2027-06-15 | Repository Operations, `register-google-play` task |
| `GPLAYDL_API_KEY` | unrecorded | 2027-06-15 | gplaydl account/API key page; then update the secret |
| `VIRUSTOTAL_API_KEY` | unrecorded | 2027-06-15 | VirusTotal account, API key; then update the secret |
| `keystore/public.jks` signing certificate | 3021-04-18 | 3020-04-18 | Replacing the keystore is a migration: installed APKs would stop updating in place |

## Runtime inventory and Dependabot

Runtime pins Dependabot cannot raise (workflow input values) are
reviewed at least once a year by the same weekly reminder job:

| Pin | Where | Review by |
| --- | --- | --- |
| Python 3.11 | `.github/actions/setup-python-project/action.yml` | 2027-06-01 |
| ubuntu-24.04 | `runs-on` in `.github/workflows/*.yml` | 2027-12-01 |
| Temurin JDK 21 | `java-version` in `.github/workflows/build.yml` | 2027-12-01 |
| Go 1.26.11 | `go-version` in `.github/workflows/operations.yml` (both occurrences must stay equal) | 2027-12-01 |

The actionlint version/SHA-256 literal in `configuration-check.yml`
must match `tools-manifest.json`; `scripts/check_docs_consistency.py`
enforces that and the other numbers in this guide. Dependabot runs
weekly after midnight Japan time (Monday 00:30/00:45), and a
Dependabot PR merges automatically once Repository Validation passes
(owner decision 2026-12-15). A Dependabot PR still open after 7 days
appears in the weekly maintenance reminder issue.

Code and comments in this repository are English; Japanese is kept
only in the `.ja.md` documents and in user-facing generated strings.

## Before removing a file

Do not delete a file just because its name looks old. Check whether it is referenced by:

1. A workflow.
2. A Python import.
3. Tests.
4. The README, this guide, or generated documentation.
5. A manual diagnostic procedure.

If a file is intentionally kept for migration or diagnosis despite having no direct references, document its purpose here.

## User documentation

Keep download instructions, architecture choices, safety information, and problem-reporting guidance in the user-facing [README](README.md). Keep implementation and operations details in this guide.

## Residual risks and single points of failure

Recorded 2026-12-15 (PDCA batch 8, P-40/P-66). These are known,
accepted-for-now exposures; no mitigation is implemented yet.

### Two-route digest verification proves transport, not publisher (P-40)

Pinned tools are verified by downloading the same asset through two
routes and requiring identical digests. Both routes ultimately serve
bytes the publisher uploaded, so agreement proves the bytes were not
corrupted or substituted in transit — it does not prove the
publisher's account or release pipeline was not compromised. A
compromised upstream could publish a malicious asset whose two
routes agree perfectly, and the pin would move to it. The same
applies to patch bundles fetched per resolved tag. Publisher
authenticity (signatures, quarantine delay, maintainer review of
each bump) is not currently verified.

Third-party patch bundles are executable code loaded by the CLI in
jobs that also hold credentials. Child processes no longer inherit
job credentials through the environment and bundle loading is not an
import-time side effect, but bundle code still runs as the same OS
user as the job and could modify workspace files. Full isolation
(separate credential-free job) is not implemented.

### Single points of failure (P-66)

- **Operating account.** The repository, releases, caches and
  Actions all live under one GitHub account, which was suspended
  once (2026-12-04, hosted-compute load) and restored 2026-12-09.
  The code/cache backup to a second account exists, but recovery is
  manual: if the account is lost again, builds and releases stop
  until a human restores them elsewhere.
- **Google Play account.** One account / AAS token serves the
  Play-first download path for most apps. If Google restricts it,
  those apps fall back to later sources (slower, sometimes older or
  unavailable) until a new account is registered. Registration now
  requires the `REGISTRATION_URL_WEBHOOK_URL` secret (private
  operator webhook) before it can run.
- **Tailscale exit node.** One Japan exit node (`galaxy-a21-1`).
  Unreachability degrades to the default route with a warning issue
  by design, but Japan-only apps (the two yuucho apps) have no
  alternative route while it is down.
- **GitHub-only source.** adguard is fetched from GitHub only; if
  that upstream stops publishing, the app stops updating with no
  fallback source.
