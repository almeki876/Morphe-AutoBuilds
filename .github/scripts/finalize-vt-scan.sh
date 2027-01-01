#!/usr/bin/env bash
# finalize-vt-scan.sh — synchronize with the background VirusTotal
# scanner started earlier in this job ("Start Concurrent VirusTotal
# Base APK Scan" records its PID in $VT_PID via $GITHUB_ENV).
#
# The in-job wait is capped (VT_IN_JOB_WAIT_SECONDS). When it expires,
# the scanner may still be writing vt-results/*; uploading the
# report in that state could persist a partially written file
# (audit AO-WF-03). This script therefore:
#   * reports vt_completed=true when no scanner is running, and
#   * otherwise terminates the scanner's whole process tree, waits
#     for it to exit, and reports vt_completed=false.  The caller
#     still uploads the atomically-written pending vt-report chunk
#     (analysis_id+hash records written before polling) so
#     release-gate recovery can poll this run's analyses.
# Mere file existence is never treated as completion. The
# create-release VirusTotal gate remains authoritative either way.
set -u

pid="${VT_PID:-}"
completed=true

is_running() {
  # A zombie still answers kill -0 but is dead; treat it as gone.
  kill -0 "$1" 2>/dev/null || return 1
  if [ -r "/proc/$1/stat" ]; then
    state="$(awk '{print $3}' "/proc/$1/stat" 2>/dev/null || true)"
    [ "$state" = "Z" ] && return 1
  fi
  return 0
}

kill_tree() {
  local target="$1" child
  for child in $(pgrep -P "$target" 2>/dev/null || true); do
    kill_tree "$child"
  done
  kill -TERM "$target" 2>/dev/null || true
}

wait_gone() {
  local target="$1" tries="$2" i
  for ((i = 0; i < tries; i++)); do
    is_running "$target" || return 0
    sleep 1
  done
  is_running "$target" && return 1
  return 0
}

if [ -n "$pid" ] && is_running "$pid"; then
  echo "::warning::VirusTotal scan (PID $pid) still running at finalization; terminating it. The pending vt-report chunk will still upload for recovery polling."
  kill_tree "$pid"
  if ! wait_gone "$pid" 10; then
    for child in $(pgrep -P "$pid" 2>/dev/null || true); do
      kill -KILL "$child" 2>/dev/null || true
    done
    kill -KILL "$pid" 2>/dev/null || true
    wait_gone "$pid" 5 || true
  fi
  completed=false
fi

echo "vt_completed=$completed"
if [ -n "${GITHUB_OUTPUT:-}" ]; then
  echo "vt_completed=$completed" >> "$GITHUB_OUTPUT"
fi
