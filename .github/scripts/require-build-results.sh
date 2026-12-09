#!/usr/bin/env bash
# Fail-closed gate for the persist-successful-state job: per-app build
# results must exist before upstream state may advance.  Extracted
# verbatim from the inline step in build.yml so the logic has one home
# and can be syntax/behavior tested (tests/test_build_workflow_scripts.py).
# Partial persistence is allowed: individual failures only warn here;
# scripts/save_successful_state.py keeps failed sources/apps pending.
if [ ! -d ./build-results ] || ! find ./build-results -name '*.txt' -print -quit | grep -q .; then
  echo "::error::Per-app build results are missing; refusing to advance successful state."
  exit 1
fi
if grep -R -E '^status=(failure|cancelled|skipped)$' ./build-results; then
  echo "::warning::At least one matrix build failed; only the healthy sources/apps will advance."
fi
