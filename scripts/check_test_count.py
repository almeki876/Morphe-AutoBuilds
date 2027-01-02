#!/usr/bin/env python3
"""Fail if unittest discovery collects fewer tests than the floor.

D-2 / C8-03: 17 tests once lived as module-level plain functions
that ``unittest discover`` (the CI gate) never collected, and an
earlier incident silently lost ~160 tests.  Discovery count is
therefore checked against a floor: any drop — a deleted file, a
renamed class, a collection error swallowed upstream — fails the
Repository Validation workflow.

When tests are added or removed *deliberately*, update
``MINIMUM_DISCOVERED_TESTS`` in this file (the single recorded
place) in the same change.

PDCA P-43: the floor had drifted 17 below the discovered count,
so 17 tests could vanish silently, and this checker itself had no
tests.  The count is now computed by ``count_discovered`` (the
same discovery the CI gate runs), the verdict by ``evaluate``
(unit-tested, including the below-floor negative case), a stale
floor (discovered > floor) prints an explicit warning naming the
exact value to record, and ``--exact`` fails unless floor and
discovered count match -- used at integration time to re-pin the
floor mechanically instead of by hand arithmetic.
"""

from __future__ import annotations

import argparse
import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Discovered-test floor for `python3 -m unittest discover tests -t .`.
# Recorded value: 1993 (R9 consolidation: 1952 + 15 R9-X + 13 R9-B04
# + 6 W3-02 + 8 A7-02 seeding - 1 force_sources_from_apps deletion,
# verified by `python -m unittest discover tests -t .` reporting
# "Ran 1993 tests" OK on the merged wt-final tree — so deleting any
# test file now fails). The 2026-12-10 wt-remove-ja batch (Japanese-
# resources gate abolished by legislative ruling) rewrote the gate
# tests in place — count unchanged, floor stays 1993.  The
# 2026-12-10 HQ-A1 batch (deterministic fail-fast / leg budget /
# resume / ETA / breaker cause) added 14 tests in
# tests/test_hq_a1_remediation.py — floor 1993 + 14 = 2007.  The
# 2026-12-10 HQ-A2 batch (content-based dispatch, HQ-C-04) added 13
# tests in tests/test_hq_a2_content_dispatch.py and the HQ-B batch
# (dispenser lifecycle HQ-C-05 / arch vocabulary HQ-H-02) added 7 —
# consolidated floor 2007 + 13 + 7 = 2027.  The 2026-12-10 HQ-D
# batch (build budget HQ-C-11 / trigger anchor HQ-C-12 /
# viability gate HQ-M-48) added 14 tests in
# tests/test_hq_d_remediation.py -- floor 2027 + 14 = 2041.  The
# 2026-12-10 HQ-F batch (cross-module download test, HQ-C-14) added
# 4 tests in tests/test_hq_cross_module_download.py -- consolidated
# floor 2041 + 4 = 2045.  The 2026-12-10 HQ-E batch (tripwire,
# HQ-C-02) added 20 tests in tests/test_hq_e_tripwire.py --
# floor 2045 + 20 = 2065.  The 2026-12-10 Phase-2 wave-1 batches
# (R1 release notes +27, R2 release-details redaction +7, T2 tool
# supply +12, L2 links/status +13, C2 cache/state +14, E2 tripwire
# archive +9, HERM hermetic tests +0) were consolidated into
# wt-hq-fix on 2026-12-10 per Fresh-Auditor order A-F1 --
# floor 2065 + 82 = 2147.  HQ-B2 (build integrity, +17 in tests/test_hq_b2_remediation.py) consolidated 2026-12-10 -- floor 2147 + 17 = 2164.  The
# 2026-12-10 Phase-2 wave-2 batches (PORD per-app provider ordering +13, POL test pollution +4, TW2 tripwire redesign +14, R3 publish gate +37,
# SDK SDK-roots precedence +5) consolidated into wt-hq-fix on 2026-12-10 -- floor 2164 + 73 = 2237.  (R3's own tree discovered 2201, i.e. +37,
# not the +36 in its first report; the consolidated discovery confirms 2237.)  The 2026-12-10 Phase-2 wave-2b batches (S security +11, PVR
# leg-deadline wiring +7, E2E2 end-to-end chain +3, SPEED cache-miss cost +10) consolidated into wt-hq-fix on 2026-12-10 -- floor 2237 + 31 = 2268.
# The 2026-12-10 draft-collect fix (by-tag 404 for drafts; in-place
# fix in scripts/draft_release.py + scripts/backup_cache_drafts.py)
# added tests/test_draft_collect_fix.py -- floor 2268 + 11 = 2279.
# The 2026-12-10 final consolidation merged the budget-stall fix
# (+18, tests/test_budgetfix_remediation.py), the silent-discard /
# error-mechanism fix (+9, tests/test_error_mechanism.py) and the
# infra fix (+8, dispenser-registration + Japan-egress tests) onto
# the 2279 draft-collect tree -- floor 2279 + 18 + 9 + 8 = 2314.
# 2026-12-10 latent-problem fixes (さき order, while split builds
# ran): push-hygiene .git exemption (+3, test_check_push_tree),
# silent-discard semantic review (+8, test_latent2_silent),
# backup draft-by-id download (+3, test_backup_cache_drafts) and
# transfer-bundle aggregation (+14,
# test_transfer_bundle_aggregation) -- floor 2314 + 3 + 8 + 3 + 14
# = 2342.
# 2026-12-10 overnight watch: run-outcomes-history known-state (+1,
# test_check_push_tree), build-apps token-step lock (+1,
# test_r4c_workflow_seams), tripwire poll-error tolerance and gh
# stderr surfacing (+2, test_hq_e_tripwire) -- floor 2342 + 4 = 2346.
# 2026-12-10 overnight watch: APKMirror variant-row versionCode
# extraction for bare-numeric versionNames (+3, test_apkmirror)
# -- floor 2346 + 3 = 2349.
# 2026-12-10 overnight watch: declared patched-output package/
# versionCode rewrites (YouTube GmsCore rename) (+4,
# test_apk_identity) -- floor 2349 + 4 = 2353.
# 2026-12-10 overnight watch: read-only gh rate-limit wait-out
# (+3, test_draft_release_contract) and Gboard Jason default
# rename declaration (+1, test_apk_identity) -- floor 2353 + 4
# = 2357.
# 2026-12-10 overnight watch: Morphe YouTube default versionCode
# declaration (+1, test_apk_identity) -- floor 2357 + 1 = 2358.
# 2026-12-10 overnight watch: asset download/upload rate-limit
# wait-out (+2, test_build_workflow_scripts) -- floor 2358 + 2
# = 2360.
# 2026-12-11 overnight watch: read-only gh GitHub-5xx/garbled
# response retry (+2, test_draft_release_contract) -- floor
# 2360 + 2 = 2362.
# 2026-12-11 overnight watch: split='base' base module + named
# required-module (chrome__module) matching (+2, test_w1b_gates)
# and package-named gplaydl payload collection (+1,
# test_aurora_play) -- floor 2362 + 3 = 2365.
# 2026-12-11 overnight watch: docbt Google News default package
# rename declaration (+1, test_apk_identity) -- floor 2365 + 1
# = 2366.
# 2026-12-11 overnight watch: build_viability plain-script import
# bootstrap (+1, test_hq_d_remediation) -- floor 2366 + 1 = 2367.
# 2026-12-11 overnight watch: bundle-default rename/versionCode
# declarations (lavinhoque33/rookie/ajstrick81) (+1,
# test_apk_identity) -- floor 2367 + 1 = 2368.
# 2026-12-11 overnight watch: VirusTotal analysis NotFound poll
# tolerance (+1, test_virustotal) -- floor 2368 + 1 = 2369.
# 2026-12-11 overnight watch: collect --only unknown-group refusal
# + workflow group-name pin (+2, test_draft_collect_fix) -- floor
# 2369 + 2 = 2371.
# 2026-12-11 release-tail audit: partial-report status downgrade +
# known-failure-set simulation + notes-step credential pin (+5,
# test_release_path_tail) -- floor 2371 + 5 = 2376.
# 2026-12-11 shelved-items fixes: smartnews pin correction, yahoo
# pin-set, disney TV slug, threads discovery/alternate codes/F-Droid
# cache, YouTube Morphe dynamic selection (+16,
# test_shelved_items_fix) -- floor 2376 + 16 = 2392.
# 2026-12-11 overnight watch: Archive Job Logs step time-box pin
# (+1, test_hq_e2_tripwire_archive) -- floor 2392 + 1 = 2393.
# 2026-12-11 overnight watch: provider-health-state.json gitignore
# negation pin (+1, test_r3_remediation) -- floor 2393 + 1 = 2394.
# 2026-12-11 upload-incomplete publication fix: draft-asset proof,
# leg exclusion/downgrade, release-id resolution cache, archive
# churn removal, bounded upload deadline/parallelism, provider-
# health force-add (+8, test_upload_incomplete_release) -- floor
# 2394 + 8 = 2402.
# 2026-12-11 job-log archive asset cap: permanent file_count 422
# fail-fast (draft_release + patch-bundle cache sibling), archive
# count-cap prune keeping newest 800 (+7, test_archive_asset_cap)
# -- floor 2402 + 7 = 2409.
# 2026-12-11 fundamental release-path hardening: leg exclusion
# instead of whole-release refusal across check/create/collect/
# workflow gates (+15, test_release_path_fundamental) -- floor
# 2412 + 15 = 2427.
# 2026-12-11 starter-asset exclusion: never-completed uploads are
# missing legs, not collectable assets (+3, test_m2_asset_names)
# -- floor 2409 + 3 = 2412.
# 2026-12-11 overnight watch: release-details commit autostash
# over the VT gate's unstaged exclusions rewrite (+1,
# test_release_path_tail) -- floor 2427 + 1 = 2428.
# 2026-12-11 overnight watch: hermetic provider-breaker state in
# DownloadApksTests (committed health state leaked an open github
# circuit into validation) (+1, test_download_apks) -- floor
# 2428 + 1 = 2429.
# 2026-12-11 cache-integrity hardening (さき order: corrupt cache
# entries must not contaminate builds): structural CRC/JSON checks,
# starter/digest-mismatch quarantine across base-APK, patch-bundle,
# tools and backup caches (+20, test_cache_integrity) -- floor
# 2429 + 20 = 2449.
# 2026-12-11 silent no-publish fix: sole AhnLab-V3 generic PUP
# detection tolerated as clean-tolerated; CIR fails loudly when
# built legs publish nothing (+6, test_silent_no_publish) --
# floor 2449 + 6 = 2455.
# 2026-12-11 hybrid handoff (item C): build-status via 1-day
# artifacts, APKs stay draft assets (+4,
# test_leg_status_artifact_handoff) -- floor 2455 + 4 = 2459.
# 2026-12-11 validation fix: release-details is pipeline-committed
# archive state, not a forbidden byproduct (+1,
# test_check_push_tree) -- floor 2459 + 1 = 2460.
# 2026-12-11 persist/draft fix: no defs after the __main__ guard in
# save_successful_state (+1, test_successful_state_cli) and
# ensure_draft surfaces the gh create error (+1,
# test_build_workflow_scripts) -- floor 2460 + 2 = 2462.
# 2026-12-11 overnight watch: draft collect API waste (+3,
# test_draft_api_waste) -- floor 2462 + 3 = 2465.
# 2026-12-11 persist publish auth: env credential helper for the
# script's own git push, auth fail-fast, shared absent sentinel
# (+5, test_persist_publish_auth) -- floor 2465 + 5 = 2470.
# VT-gate attribution fault injection 2026-12-11 (+6,
# test_vt_gate_attribution) -- floor 2470 + 6 = 2476.
# Detailed inspection before tolerating AhnLab-V3-only PUP
# 2026-12-11 (+7, test_vt_detailed_inspection) -- floor
# 2476 + 7 = 2483.
# Emergency HQ P0 batches 2026-12-11: publish fail-closed (+11,
# test_hq_publish_failclosed), VT verdict contradictions (+28,
# test_hq2_vt_verdicts), identity/version strictness (+18,
# test_hq_b3_identity_version), silent-green failures (+11,
# test_hq4_silent_green) -- 11+28+18+11 = 68.
# 2026-12-11 CIR rate-limit budget: +1 test.
# floor 2483 + 68 + 1 = 2552.
# Integration ledger 2026-12-11 (wt-int2): +19
# (test_int2_ledger: C-1 scale, C-2/C-4 rate-limit waits, A-3/A-4,
# B-4 all-paths inspection, B-7, E-2 resume wiring) -- 2552 + 19.
# Re-audit blocking orders 2026-12-11: +27 (test_reaudit_blocking:
# B-1 duplicate candidates, B-2 anchored PUP, B-3 inspection
# evidence, B-4 stale known extras, B-5 strict exclusion reporter,
# E-B1 dispatch headroom, E-B2/C-low resume) -- 2571 + 27.
# API-call reduction 2026-12-11: +11 (test_api_call_reduction:
# counter, caches, batch upload, leg-meta, REST deletes, budget,
# 92-leg fixture) -- 2598 + 11.
# API cuts round 2 2026-12-11: +15 (test_api_cuts2: seeded draft
# id, early-stop listing, leg-meta artifacts, shared snapshot,
# counter aggregation, workflow wiring) -- 2609 + 15.
# Final-APK VT inspection abolished 2026-12-11 (owner decision):
# final-gate/scan tests deliberately removed or rewritten as
# base-gate tests -- floor 2624 - 59 = 2565 (discovery-verified).
# Ensure-draft id-resolution retry 2026-12-11 (+1,
# test_api_cuts2) -- floor 2565 + 1 = 2566.
# Cache restore adopts file versionCode 2026-12-11 (+1,
# test_w1b_gates) -- floor 2566 + 1 = 2567.
# Efficiency audit #2 code-side orders 2026-12-12 (+28,
# test_efficiency_audit2: scheduled-run watch, tripwire firing
# proof, tail proof gate, integration backlog, API partial-count
# inventory) -- floor 2567 + 28 = 2595.
# Morphe YouTube versionCode regression 2026-12-12 (+1,
# test_morphe_youtube_version_code) -- floor 2604.
# Compressed native libs + extractNativeLibs=false 2026-12-13 (+3,
# test_manifest_split_fix StoreNativeLibsTests + wiring) -- floor
# 2605 + 3 = 2608 (discovery-verified).
# Declared versionCode option must be force-enabled 2026-12-13 (+1,
# test_morphe_youtube_version_code) -- floor 2608 + 1 = 2609.
# versionCode floor registry/gate 2026-12-13 (+9,
# test_version_code_floor) -- floor 2609 + 10 = 2619.
# PDCA batch-10 2026-12-15 (P-43): the floor had drifted 17 below
# the discovered count (2636); batch-10 added 20 tests
# (test_pdca_b10_ci_gate) and the floor is re-pinned mechanically
# to the discovered count, verified with --exact:
# floor 2619 + 17 (drift) + 20 = 2656.
# VT spare-secret keys 2026-12-16 (+3, test_pdca_vt_multi_key
# SpareSecretEnvTests) -- floor 3072 + 3 = 3075.
# Pinned-source cap 2026-12-17 (+4, test_pdca_pinned_source_cap)
# -- floor 3075 + 4 = 3079.
# Backup transient-transfer retry 2026-12-19 (+1,
# test_backup_cache_drafts) -- floor 3084 + 1 = 3085.
# 2026-12-19: backup destination moved to the BACKUP_REPO secret
# (missing-destination config error + destination scrub tests)
# -- floor 3085 + 2 = 3087.
# External-cron check-slot duplicate guard 2026-12-22 (+21,
# tests/test_check_slot_guard.py) -- floor 3091 + 21 = 3112.
# 2026-12-23 windy sibling-code fix: CLI [versionCodes] identity
# (+3, test_versioncodes_cli_metadata /
# test_configured_identity_enrichment) -- floor 3112 + 3 = 3115.
# 2026-12-23 partial source-failure degraded slot (+3,
# test_pdca_b4_child1 SourceHealthIssueSyncTests)
# -- floor 3115 + 3 = 3118.
# 2026-12-24 draft-cache listing status (+3,
# test_w1c_bundle_integrity CacheListingStatusTests)
# -- floor 3118 + 3 = 3121.
# 2026-12-24 Codeberg patch-source support (+12,
# tests/test_codeberg_source.py) -- floor 3121 + 12 = 3133.
# 2026-12-24 closeout: morning-entree Any policy (+1), watch real
# payload name (+2), scan-failure auto-close (+1) -- floor 3134 + 4.
# 2026-12-25 workflow curl retry gate (+1,
# test_pdca_b4_scheduled_watch WorkflowShapeTests)
# -- floor 3138 + 1 = 3139.
# 2026-12-25 GitLab generic-package asset link (#1709) (+1,
# test_update_tool_manifest) -- floor 3139 + 1 = 3140.
# 2026-12-25 tool-manifest issue auto-close (#1709) (+1,
# test_g3_workflow_root_causes) -- floor 3140 + 1 = 3141.
# 2026-12-25 DERP pong reachability (#1710) (+2,
# test_tailscale_exit_node_safety) -- floor 3141 + 2 = 3143.
# 2026-12-25 patch-bundle cache intra-tag prune (+5,
# test_download_all_tools / test_patch_bundle_cache)
# -- floor 3143 + 5 = 3148.
# 2026-12-25 prerelease ordering / channel tag / toolchain anchor /
# App Status published version / provider-health cached bundle
# (+23, test_prerelease_ordering_regressions)
# -- floor 3148 + 23 = 3171.
# 2026-12-25 countdown-widget Uptodown route (#1711) (+2,
# test_app_metadata) -- floor 3171 + 2 = 3173.
# 2026-12-25 source registration/upstream mismatch health errors
# (+8) -- floor 3173 + 8 = 3181.
# 2026-12-25 VirusTotal 409 already-queued handling / stale budget
# extension / same-hash dedupe (+9, test_virustotal_409_recovery)
# -- floor 3181 + 9 = 3190.
# 2026-12-25 reinspection stale coordinates A-D1 (+3,
# test_reinspect_20261225) -- floor 3190 + 3 = 3193.
# 2026-12-25 reinspection App Status per-leg dates A-D3 (+2,
# test_reinspect_20261225) -- floor 3193 + 2 = 3195.
# 2026-12-25 reinspection stale arch catalog links A-D4 (+2,
# test_reinspect_20261225) -- floor 3195 + 2 = 3197.
# 2026-12-25 reinspection operations concurrency/dispatch B1/B3 (+4,
# test_reinspect_20261225) -- floor 3197 + 4 = 3201.
# 2026-12-25 reinspection slot-guard skip-success B2 (+3,
# test_reinspect_20261225) -- floor 3201 + 3 = 3204.
# 2026-12-25 refresh proof: status provider section dropped (+1,
# test_reinspect_20261225) -- floor 3204 + 1 = 3205.
# 2026-12-25 code reinspection D-02/D-03 withheld fail-closed (+4,
# test_reinspect_20261225) -- floor 3205 + 4 = 3209.
# 2026-12-25 code reinspection D-04/D-07 ordering+retry (+2,
# test_reinspect_20261225) -- floor 3209 + 2 = 3211.
# 2026-12-25 VT stale-verdict re-upload (+4,
# test_virustotal_reupload) -- floor 3207 + 4 = 3211.
# 2026-12-26 patch-bundle content dedup dual-read (+8,
# test_patch_bundle_cache ContentManifestDedupTests)
# -- floor 3211 + 8 = 3219.
# 2026-12-26 housekeeping external-trigger guard (+17,
# test_housekeeping_slot_guard) -- floor 3219 + 17 = 3236.
# 2026-12-26 cache-first hybrid (all legs) + old-arch catalog
# drop (+11, test_cache_hybrid_20261226) plus +8 discovered
# drift from concurrent 2026-12-26 landings (reseam index etc.)
# that arrived without a floor bump
# -- floor 3236 + 11 + 8 = 3255.
# 2026-12-26 Mi Fitness multi-source (+2, test_gboard_multi
# MiFitnessMultiSourceTests) -- floor 3255 + 2 = 3257.
# 2026-12-26 Mi Fitness Obtainium combined-button regression (+1)
# -- floor 3257 + 1 = 3258.
# 2026-12-26 Gboard four side-by-side legs (+4, test_gboard_multi,
# test_validate_release_details, test_apk_identity)
# -- floor 3258 + 4 = 3262.
# 2026-12-26 anddea Reseam wiring, exception removed (+3 net:
# test_reseam_index conversion/exclusions/kind-isolation/command,
# test_check_upstream_sources reseam-accepted) -- floor 3262 + 3 = 3265.
# 2026-12-26 Slack aggregate-only selection guard (+1,
# test_validate_repository) -- floor 3265 + 1 = 3266.
# 2026-12-26 Reseam disable partition for upstream-removed
# patches (+2, test_reseam_index) -- floor 3266 + 2 = 3268.
# 2026-12-27 Gmail APKMirror signature-shorthand versionCode fix
# (+11, test_apkmirror VariantVersionCodeTests incl. legacy row forms)
# -- floor 3337 + 11 = 3348.
# 2026-12-27 Search Site draft-release exclusion (+1,
# test_search_site_supported_version) -- floor 3348 + 1 = 3349.
# 2026-12-27 display root-cause sweep (+7: Obtainium/status/VT/
# below/excluded in test_search_site_supported_version, space-
# version below marker in test_cache_hybrid_20261226)
# -- floor 3349 + 7 = 3356.
# 2026-12-27 judicial non-blocking findings 1-4 (+7:
# JudicialNonBlockingFixTests in
# test_search_site_supported_version: patchCount derivation and
# inflation rejection, withheld fail-closed, Obtainium single
# wrong/correct bundle and exact multi-leg proof, composite
# version comparison) -- floor 3356 + 7 = 3363.
# 2026-12-28 ANSI escape strip + catalog validation (+4:
# AnsiEscapeTests in test_search_site_supported_version and
# test_record_build_status) -- floor 3363 + 4 = 3367.
# 2026-12-28 mass-failure incident auto-close (+8:
# MassIncidentAutoCloseTests in test_pdca_b11_notes_records)
# -- floor 3367 + 8 = 3375.
# 2026-12-28 dict-form excluded_patches unpack + validate type
# check (+2: AnsiEscapeTests in
# test_search_site_supported_version) -- floor 3375 + 2 = 3377.
# 2026-12-28 excludedPatches exact-duplicate union + validate
# rejection (+2: ExcludedDuplicateTests in
# test_search_site_supported_version) and unsafe-verdict 7-day
# freshness (+4: UnsafeFreshnessTests in test_virustotal, +1:
# DurableCacheDropRuleTests in test_virustotal_durable_cache)
# -- floor 3377 + 7 = 3384.
# 2026-12-28 provider-health declared-skip classification
# (+6: DeclaredSkipHealthTests in test_pdca_b2_provider_health)
# -- floor 3384 + 6 = 3390.
# 2026-12-28 unsafe-verdict freshness 7d -> 1d, applied to
# merge/gate/recovery consumers too (+1: persistent-cache drop
# test in test_virustotal UnsafeFreshnessTests)
# -- floor 3390 + 1 = 3391, plus merge/gate/recovery
# unsafe-freshness tests (+3) -- floor 3391 + 3 = 3394.
# 2026-12-28 unsafe verdicts never reused (fresh query/re-analysis
# every scan; existing unsafe tests tightened, +1 queued-verdict
# baseline test in test_virustotal UnsafeFreshnessTests)
# -- floor 3394 + 1 = 3395.
# 2026-12-29 23:00-slot fixes (+5: test_fix2300_20261229 --
# shared-package cache code, snapshot --slurp/--jq, app slug
# normalization, unsupported-package classification x2)
# -- floor 3395 + 5 = 3400, plus judicial re-inspection
# downstream unsupported tests (+3) -- floor 3400 + 3 = 3403,
# plus aggregate/new-target tests (+2) -- floor 3403 + 2 = 3405.
# 2026-12-29 capcut kazexor -> kveld9 source switch (+3:
# test_capcut_kveld_20261229 registration coherence)
# -- floor 3405 + 3 = 3408.
# 2026-12-29 #1784/#1787 withdrawn recorded release adoption +
# parse_candidate letter-name round-trip (+11:
# test_fix1784_20261229)
# -- floor 3408 + 11 = 3419.
# 2027-01-01 kazexor 12-app leg addition (+4:
# test_kazexor_12apps_20270101 registration coherence)
# -- floor 3419 + 4 = 3423.
# 2027-01-01 kazexor first-build failure fixes (+1:
# test_first_build_failures_stay_fixed)
# -- floor 3423 + 1 = 3424.
# 2027-01-01 kazexor zalo disable dropped on bundle-default route
# (+1: test_config_disable_survives_bundle_default_route)
# -- floor 3424 + 1 = 3425, and the floor had drifted 19 below the
# discovered count (3444); record the exact discovered count as
# this script's stale-floor warning directs.  Drift breakdown
# (identified 2027-01-01): commit 93ef077 (2026-12-29 Obtainium
# source-replacement registrations) added 20 tests
# (test_generate_obtainium_md +8, test_validate_repository +3,
# test_verify_download_links +9) and removed 1
# (test_ancient_release_outside_plausible_window), net +19,
# without a floor bump.
# 2027-01-01 kazexor closeout (+3: txt-route config-disable
# merge, patch-flag dedup/disable-wins, WARN_ALLOW stale-entry
# guard in test_kazexor_12apps_20270101)
# -- floor 3444 + 3 = 3447, plus judicial no-ship fixes
# (+2: disable-cancels-every-enable fail-closed, txt-route
# conflict/name-cleaning) -- floor 3447 + 2 = 3449.
# 2027-01-01 kazexor fix-all (+8: candidate-major ordering,
# VT fresh all legs, icon staleness, disable-only CLI)
# -- floor 3449 + 8 = 3457, plus judicial no-ship 72/100
# remediation (+13: fallback/browser candidate scope and
# restore-scope equivalence x4, scan-start date proof x3,
# previous-run pending x3, export invalid-payload warning
# x2, same-hash concurrent upload dedupe x1)
# -- floor 3457 + 13 = 3470, +40 vt-ledger-handoff 2027-01-01 = 3510.
# 2027-01-02 resume-forbidden recovered-tag guard (+18)
# -- floor 3510 + 18 = 3528.
# 2027-01-02 efficiency audit (+23) -- floor 3528 + 23 = 3551.
MINIMUM_DISCOVERED_TESTS = 3551


def count_discovered(root: Path = ROOT) -> int:
    """Discovered test count, collected exactly as the CI gate does."""
    os.chdir(root)
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    # Match the CI gate's collection mode (`discover tests -t .`):
    # modules load as the `tests` package, which also runs the
    # environment pinning in tests/__init__.py.
    suite = unittest.TestLoader().discover(
        "tests", top_level_dir=str(root)
    )
    return suite.countTestCases()


def evaluate(
    count: int,
    floor: int = MINIMUM_DISCOVERED_TESTS,
    exact: bool = False,
) -> tuple[int, str]:
    """(exit_code, message) for a discovered count against the floor."""
    if count < floor:
        return 1, (
            "error: discovered test count dropped below the floor; "
            "tests were lost or stopped being collected. If the "
            "removal was deliberate, lower MINIMUM_DISCOVERED_TESTS "
            "in scripts/check_test_count.py in the same change."
        )
    if count > floor:
        message = (
            f"warning: floor is stale by {count - floor}; record "
            f"MINIMUM_DISCOVERED_TESTS = {count} in "
            "scripts/check_test_count.py in the same change that "
            "added the tests, or the difference can vanish silently."
        )
        return (1 if exact else 0), message
    return 0, "floor matches the discovered count exactly."


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--exact", action="store_true",
        help="fail unless the floor equals the discovered count "
        "(integration-time re-pin check)",
    )
    args = parser.parse_args(argv)
    count = count_discovered()
    print(
        f"Discovered {count} tests "
        f"(floor: {MINIMUM_DISCOVERED_TESTS})."
    )
    code, message = evaluate(count, exact=args.exact)
    print(message, file=sys.stderr if code else sys.stdout)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
